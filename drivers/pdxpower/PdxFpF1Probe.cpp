// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 Fingerprint F1 Zero-Write Go/No-Go Probe (F1-1 GPIO/IRQ, F1-2 UFS RO RPMB, F1-3 SM8550 SmcInvoke/KM).
// STRICT SAFETY GUARANTEES:
//   - Optional delayed F2 init requires persistent data and valid stock inputs.
//   - Hard isolation on GPIO: only maps TLMM GPIO 40 (0x0f128000) & GPIO 42 (0x0f12a000); never touches GPIO 32..39 / 72 / L1E / L3E.
//   - Hard read-only RPMB: never issues Type 1 or Type 3; delegates to NativeUfs read-only guard.
//   - Hard read-only Keymaster64: only 0x200 (GET_VERSION) and 0x205 (GET_AUTH_TOKEN_KEY); never prints any key or RPMB payload bytes.

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <kern/thread_call.h>
#include <libkern/libkern.h>
#ifndef PDX_FP_AUTO_LOAD
#define PDX_FP_AUTO_LOAD 0
#endif
#if PDX_FP_AUTO_LOAD && __has_include("F3Record.h")
#define F1_ENABLED 1
#include <kern/thread.h>
#include "F1Load.h"
static f1load::Gate f1Gate={};
static bool f1Publishing=false;
static const char *f1Status() {
    static const char *const names[]={"0","ok","enoent","badperm","badhash","err","size","busy","wait","reading"};
    unsigned i=f1Gate.get();
    return i<sizeof(names)/sizeof(names[0])?names[i]:"err";
}
#else
#define F1_ENABLED 0
static const char *f1Status() { return "0"; }
#endif
#include <stdint.h>
#include <string.h>

#include <IOKit/IOService.h>
#include <mach/kmod.h>
extern "C" void pdx_scm_enter(void);
extern "C" void pdx_scm_exit(void);
#include "PdxFpBridgeCore.h"
#include "PdxFpF2Core.h"
#include "F3Record.h"
extern "C" int pdx_f3_available(void);
extern "C" void pdx_f3_quarantine(void);
extern "C" int pdx_f3_io(int,uint8_t *,unsigned *);
extern "C" int pdx_f3_provision_idle(void);
#include "QcomRpmh.h"

extern "C" {
IOReturn armcpu_spi_share(uint32_t intid, void (*handler)(void *), void *context) __attribute__((weak_import));
IOReturn armcpu_spi_mask(uint32_t intid, bool masked) __attribute__((weak_import));
uint64_t armcpu_spi_count(uint32_t intid) __attribute__((weak_import));

int native_ufs_rpmb_query_desc(uint8_t descIdn, uint8_t index, uint8_t selector,
                               uint8_t *outBuf, uint32_t maxLen, uint32_t *outLen,
                               uint32_t *outRespCode) __attribute__((weak_import));
int native_ufs_rpmb_cmd_ro(const uint8_t *reqFrame, uint32_t reqLen,
                           uint8_t *rspFrame, uint32_t rspLen,
                           uint32_t *outScsi, uint32_t *outSense) __attribute__((weak_import));
void native_ufs_rpmb_stats(uint32_t out[7]) __attribute__((weak_import));
int  native_ufs_rpmb_verify_gk22_magic(void) __attribute__((weak_import));
int  native_ufs_rpmb_set_write_gate(uint32_t magic, uint32_t enable) __attribute__((weak_import));
int  native_ufs_rpmb_write_gk_guarded(const uint8_t *frames, uint32_t numSectors, uint32_t relWrCount,
                                      uint8_t *rsp512, uint32_t *outScsi, uint32_t *outSense) __attribute__((weak_import));
void native_ufs_rpmb_write_stats(uint32_t out[7]) __attribute__((weak_import));

extern volatile int32_t  native_buttons_stats[10] __attribute__((weak_import));
extern kmod_info_t g_kernel_kmod_info;
void pdx_fp_userclient_static_init(void) __asm__("__GLOBAL__sub_I_PdxFpUserClient.cpp") __attribute__((weak_import));
int  pdx_fp_service_start(void) __attribute__((weak_import));
void pdx_fp_bridge_wot_isr_notify(uint64_t tsNs) __attribute__((weak_import));
static volatile uint32_t gFpBridgePublishPending = 0U;
static volatile uint32_t gFpBridgeWotDispatchEn  = 0U;
extern volatile uint32_t native_buttons_keys[6]   __attribute__((weak_import));

int  native_sony_shared_resources_init(void) __attribute__((weak_import));
int  sony_shared_config_lock(void)           __attribute__((weak_import));
void sony_shared_config_unlock(void)         __attribute__((weak_import));
int  sony_shared_vote(unsigned client, const char *resource, unsigned mode,
                      unsigned microvolts, bool enabled) __attribute__((weak_import));

struct sony_rpmh_io {
    void *context;
    uint32_t (*read)(void *, uint32_t);
    void (*write)(void *, uint32_t, uint32_t);
    void (*delay_us)(void *, unsigned);
    uint32_t (*completed)(void *);
};
struct sony_rpmh {
    struct sony_rpmh_io io;
    uint32_t tcs_base, active_mask, claimed, poisoned, irq_original;
    uint32_t control, status, cmd_enable, msgid, cmd_addr, cmd_data, cmd_status, resp_data, wait;
    unsigned cmd_stride, ncpt;
    int last_error;
    uint32_t last_tcs, last_address, last_status, last_command;
};
int sony_rpmh_init(struct sony_rpmh *, const struct sony_rpmh_io *, uint32_t tcs_base,
                   unsigned drv_id, uint32_t active_mask) __attribute__((weak_import));
int sony_rpmh_transfer(struct sony_rpmh *, uint32_t address, bool write,
                       uint32_t *value) __attribute__((weak_import));
}

namespace {

using namespace pdx_fp_f1;
using namespace pdx_fp_f15;
using namespace pdx_fp_f175;
using namespace pdx_fp_f2;

// ============================================================================
// Common MMIO & Cache Helpers
// ============================================================================
struct MmioWin {
    IOMemoryMap *map = nullptr;
    volatile uint32_t *va = nullptr;
};

static bool mapMmio(MmioWin &w, uint64_t pa, uint64_t bytes) {
    if (f15IsForbiddenMmioRange(pa, bytes)) return false;
    if (w.va) return true;
    IODeviceMemory *mem = IODeviceMemory::withRange(pa, bytes);
    if (!mem) return false;
    w.map = mem->map(kIOMapAnywhere | kIOMapInhibitCache);
    mem->release();
    if (!w.map) return false;
    w.va = reinterpret_cast<volatile uint32_t *>(w.map->getVirtualAddress());
    return w.va != nullptr;
}

static bool mapMmioRo(MmioWin &w, uint64_t pa, uint64_t bytes) {
    if (f175CheckMmioAccess(pa, bytes, false) != 0) return false;
    if (w.va) return true;
    IODeviceMemory *mem = IODeviceMemory::withRange(pa, bytes);
    if (!mem) return false;
    w.map = mem->map(kIOMapAnywhere | kIOMapInhibitCache | kIOMapReadOnly);
    if (!w.map) {
        w.map = mem->map(kIOMapAnywhere | kIOMapInhibitCache);
    }
    mem->release();
    if (!w.map) return false;
    w.va = reinterpret_cast<volatile uint32_t *>(w.map->getVirtualAddress());
    return w.va != nullptr;
}

static void unmapMmio(MmioWin &w) {
    if (w.map) {
        w.map->release();
        w.map = nullptr;
    }
    w.va = nullptr;
}

static inline uint32_t mmioRd(volatile uint32_t *va, uint32_t byteOff) {
    return va[byteOff / 4];
}

static inline void mmioWr(volatile uint32_t *va, uint32_t byteOff, uint32_t val) {
    va[byteOff / 4] = val;
    __asm__ volatile("dsb sy" ::: "memory");
}

static uint64_t nowNs() {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns;
}

static void cacheCleanToPoc(const void *start, size_t len) {
    if (!start || len == 0) return;
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    const uintptr_t line = static_cast<uintptr_t>(4) << ((ctr >> 16) & 15U);
    const uintptr_t begin = reinterpret_cast<uintptr_t>(start) & ~(line - 1);
    const uintptr_t end = reinterpret_cast<uintptr_t>(start) + len;
    for (uintptr_t a = begin; a < end; a += line) {
        __asm__ volatile("dc cvac, %0" :: "r"(a) : "memory");
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

static void cacheCleanInvToPoc(const void *start, size_t len) {
    if (!start || len == 0) return;
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    const uintptr_t line = static_cast<uintptr_t>(4) << ((ctr >> 16) & 15U);
    const uintptr_t begin = reinterpret_cast<uintptr_t>(start) & ~(line - 1);
    const uintptr_t end = reinterpret_cast<uintptr_t>(start) + len;
    for (uintptr_t a = begin; a < end; a += line) {
        __asm__ volatile("dc civac, %0" :: "r"(a) : "memory");
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

// ============================================================================
// F1-1: Non-Secure GPIO 40/42 + PM8550 GPIO 9 (PPID 0x190) + Storm Guard
// ============================================================================
// Verified from live.dts & TouchBoard.h:
//   TLMM base = 0x0f100000, stride 0x1000 -> GPIO 40 = 0x0f128000, GPIO 42 = 0x0f12a000.
//   TLMM Summary GIC SPI = 208 -> intid = 208 + 32 = 240 (level).
//   PM8550 (SID 1) GPIO base = 0x8800 -> GPIO 9 = 0x9000 -> PPID = 0x190.
static constexpr uint64_t kTlmmGpio40Pa = 0x0F100000ULL + 40ULL * 0x1000ULL;
static constexpr uint64_t kTlmmGpio42Pa = 0x0F100000ULL + 42ULL * 0x1000ULL;
static constexpr uint32_t kTlmmSummaryIntId = 208U + 32U;

static constexpr uint64_t kSpmiCorePa = 0x0C400000ULL;
static constexpr uint64_t kSpmiCnfgPa = 0x0C42D000ULL;
static constexpr uint64_t kSpmiObsPa  = 0x0C440000ULL;
static constexpr uint64_t kSpmiChnlPa = 0x0C500000ULL;
static constexpr uint16_t kPm8550Gpio9Ppid = 0x190U;

static MmioWin gGpio40Win, gGpio42Win;
static MmioWin gSpmiCore, gSpmiCnfg, gSpmiObs, gSpmiChnl;
static IOLock *gFpLock = nullptr;
static uint8_t gKmRspBuf[kKmAuthKeyRspBytes];
static uint8_t gKmVerRspBuf[kKmGetVerRspBytes];
static uint8_t gRpmbReqBuf[kRpmbFrameBytes];
static uint8_t gRpmbReqBuf2[kRpmbFrameBytes];
static uint8_t gRpmbRspBuf[kRpmbFrameBytes];
static F15Orchestrator gF15Orch;
#if PDX_DEV_DIAG
static F175Runner       gF175Runner;
static F175TouchSession gF175Touch;
#else
// F2 and the hardware ISR share the one-shot ring. No F175 session in daily builds.
static struct { decltype(F175TouchSession::ring) ring; } gF175Touch;
#endif
static IrqStormState gStorm;
static volatile uint32_t gIrqSharedAttached = 0;
static volatile uint32_t gIrqArmed = 0;
static volatile uint32_t gIrqSpurious = 0;
static volatile uint32_t gIrqLastLvl = 0;
static volatile uint32_t gF175TouchIrqHook = 0;

static bool fpEnsureLock() {
    IOLock *cur = __atomic_load_n(&gFpLock, __ATOMIC_ACQUIRE);
    if (cur) return true;
    IOLock *fresh = IOLockAlloc();
    if (!fresh) return false;
    IOLock *expected = nullptr;
    if (!__atomic_compare_exchange_n(&gFpLock, &expected, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        IOLockFree(fresh);
    }
    return true;
}

static uint32_t fpGpio40IsrRd(void *, uint32_t off) {
    return mmioRd(gGpio40Win.va, off);
}

static void fpGpio40IsrWr(void *, uint32_t off, uint32_t val) {
    mmioWr(gGpio40Win.va, off, val);
}

static uint64_t fpGpio40IsrNowNs(void *) {
    return nowNs();
}

static void fpGpio40Isr(void *) {
    if (!gGpio40Win.va) return;
    F175Gpio40IsrRegs regs;
    regs.ctx   = nullptr;
    regs.rd    = &fpGpio40IsrRd;
    regs.wr    = &fpGpio40IsrWr;
    regs.nowNs = &fpGpio40IsrNowNs;
    const bool fired = f175HandleGpio40OneShotIsr(regs, &gIrqArmed, &gF175TouchIrqHook,
                                                  &gIrqSpurious, &gIrqLastLvl,
                                                  gStorm, gF175Touch.ring);
    if (fired && __atomic_load_n(&gFpBridgeWotDispatchEn, __ATOMIC_ACQUIRE) != 0U &&
        &pdx_fp_bridge_wot_isr_notify) {
        pdx_fp_bridge_wot_isr_notify(nowNs());
    }
}

static bool fpEnsureGpioMaps() {
    return mapMmio(gGpio40Win, kTlmmGpio40Pa, 0x1000) &&
           mapMmio(gGpio42Win, kTlmmGpio42Pa, 0x1000);
}

// Self-contained SPMI v7 lookup/read/write for PM8550 GPIO 9 (PPID 0x190) ONLY.
struct SpmiPpidInfo {
    uint32_t version = 0;
    uint32_t apids = 0;
    int apid = -1;
    int owner = -1;
    bool irqOwner = false;
    bool ok = false;
};

static bool fpEnsureSpmiRoMaps() {
    return mapMmio(gSpmiCore, kSpmiCorePa, 0x3000) &&
           mapMmio(gSpmiCnfg, kSpmiCnfgPa, 0x4000) &&
           mapMmio(gSpmiObs,  kSpmiObsPa,  0x80000);
}

static SpmiPpidInfo fpFindPm8550Gpio9() {
    SpmiPpidInfo info;
    if (!fpEnsureSpmiRoMaps()) return info;
    info.version = gSpmiCore.va[0];
    if (info.version < 0x70000000U || info.version >= 0x80000000U) return info;
    info.apids = gSpmiCore.va[0x04 / 4] & 0x7FFU;
    if (info.apids == 0 || info.apids > 1024U) return info;
    for (uint32_t a = 0; a < info.apids; ++a) {
        const uint32_t m = gSpmiCore.va[(0x2000U + 4U * a) / 4];
        if (((m >> 8) & 0xFFFU) == kPm8550Gpio9Ppid) {
            info.apid = static_cast<int>(a);
            info.irqOwner = (m & (1U << 24)) != 0;
            info.owner = static_cast<int>(gSpmiCnfg.va[a] & 0x7U);
            info.ok = true;
            break;
        }
    }
    return info;
}

static int fpSpmiObsRead8(int apid, uint8_t reg, uint8_t *val) {
    if (!val || apid < 0 || apid >= 1024 || !gSpmiObs.va) return kFpErrInval;
    volatile uint32_t *ch = gSpmiObs.va + (0x20U * static_cast<uint32_t>(apid)) / 4;
    // EXT_READL (op=1), bc=0 (1 byte)
    ch[0] = (1U << 27) | (static_cast<uint32_t>(reg) << 4);
    __asm__ volatile("dsb sy" ::: "memory");
    for (unsigned i = 0; i < 100000; ++i) {
        const uint32_t st = ch[0x08 / 4];
        if (st & 1U) {
            if (st & 0xEU) return kFpErrIo;
            *val = static_cast<uint8_t>(ch[0x18 / 4] & 0xFFU);
            return 0;
        }
    }
    return kFpErrBusy;
}

static int fpSpmiChnlWrite8(int apid, uint8_t reg, uint8_t val) {
    if (apid < 0 || apid >= 1024) return kFpErrInval;
    if (!mapMmio(gSpmiChnl, kSpmiChnlPa, 0x400000)) return kFpErrNoMem;
    volatile uint32_t *ch = gSpmiChnl.va + (0x1000U * static_cast<uint32_t>(apid)) / 4;
    ch[0x10 / 4] = val;
    __asm__ volatile("dsb sy" ::: "memory");
    // EXT_WRITEL (op=0), bc=0 (1 byte)
    ch[0] = (0U << 27) | (static_cast<uint32_t>(reg) << 4);
    __asm__ volatile("dsb sy" ::: "memory");
    for (unsigned i = 0; i < 100000; ++i) {
        const uint32_t st = ch[0x08 / 4];
        if (st & 1U) {
            return (st & 0xEU) ? kFpErrIo : 0;
        }
    }
    return kFpErrBusy;
}

static int fpDrivePm8550Gpio9Out(int apid, bool high) {
    uint8_t sub = 0x10U;
    (void)fpSpmiObsRead8(apid, 0x05U, &sub);
    // Verified from pinctrl-spmi-gpio.ko (0x1720..0x1894) & live.dtb EGIS_VCC_active/sleep:
    //   DIG_VIN_CTL(0x41) = 0x01 (power-source = <1>)
    //   DIG_PULL_CTL(0x42) = 0x05 (bias-disable = PMIC_GPIO_PULL_DISABLE)
    //   DIG_OUT_DRV_CTL(0x45) = 0x01 (CMOS push-pull, low/normal strength)
    //   LV/MV (sub >= 0x0E): MODE_CTL(0x40) = 0x01 (DIGITAL_OUTPUT),
    //                        LV_MV_DIG_OUT_SOURCE_CTL(0x44) = (high ? 0x80 : 0x00) (normal | out_val<<7)
    //   EN_CTL(0x46) = 0x80 (PERPH_EN)
    int rc = fpSpmiChnlWrite8(apid, 0x41U, 0x01U);
    if (rc == 0) rc = fpSpmiChnlWrite8(apid, 0x42U, 0x05U);
    if (rc == 0) rc = fpSpmiChnlWrite8(apid, 0x45U, 0x01U);
    if (sub >= 0x0EU) {
        const uint8_t want44 = high ? 0x80U : 0x00U;
        if (rc == 0) rc = fpSpmiChnlWrite8(apid, 0x40U, 0x01U);
        if (rc == 0) rc = fpSpmiChnlWrite8(apid, 0x44U, want44);
        if (rc == 0) rc = fpSpmiChnlWrite8(apid, 0x46U, 0x80U);
        if (rc == 0) {
            uint8_t rd44 = 0xFFU;
            if (fpSpmiObsRead8(apid, 0x44U, &rd44) != 0 || (rd44 & 0x8FU) != want44) {
                rc = kFpErrIo;
            }
        }
    } else {
        if (rc == 0) rc = fpSpmiChnlWrite8(apid, 0x40U, high ? 0x11U : 0x10U);
        if (rc == 0) rc = fpSpmiChnlWrite8(apid, 0x46U, 0x80U);
    }
    return rc;
}

static unsigned fpFormatGpioStatus(char *out, unsigned size, const char *prefix) {
    if (!fpEnsureGpioMaps()) {
        return static_cast<unsigned>(snprintf(out, size, "ERR FP gpio map failed\n"));
    }
    const uint32_t c40 = mmioRd(gGpio40Win.va, 0x00);
    const uint32_t i40 = mmioRd(gGpio40Win.va, 0x04);
    const uint32_t ic40 = mmioRd(gGpio40Win.va, 0x08);
    const uint32_t is40 = mmioRd(gGpio40Win.va, 0x0C);
    const uint32_t c42 = mmioRd(gGpio42Win.va, 0x00);
    const uint32_t i42 = mmioRd(gGpio42Win.va, 0x04);
    const uint64_t gicCnt = (&armcpu_spi_count) ? armcpu_spi_count(kTlmmSummaryIntId) : 0ULL;

    SpmiPpidInfo p9 = fpFindPm8550Gpio9();
    uint8_t p9St = 0xFF, p9Mode = 0xFF, p9Vin = 0xFF, p9Src44 = 0xFF, p9En = 0xFF;
    int p9Rc = -1;
    if (p9.ok) {
        p9Rc = fpSpmiObsRead8(p9.apid, 0x08, &p9St);
        if (p9Rc == 0) p9Rc = fpSpmiObsRead8(p9.apid, 0x40, &p9Mode);
        if (p9Rc == 0) p9Rc = fpSpmiObsRead8(p9.apid, 0x41, &p9Vin);
        if (p9Rc == 0) p9Rc = fpSpmiObsRead8(p9.apid, 0x44, &p9Src44);
        if (p9Rc == 0) p9Rc = fpSpmiObsRead8(p9.apid, 0x46, &p9En);
    }

    int n = snprintf(out, size,
        "%s gpio40_lvl=%u cfg=0x%03x io=0x%x icfg=0x%03x ists=0x%x "
        "gpio42_lvl=%u(out=%u) cfg=0x%03x io=0x%x "
        "irq_armed=%u irq_shared=%u irq_cnt=%u storm_ev=%u masked_storm=%u spur=%u gic240=%llu "
        "pm8550_g9: ok=%u apid=%d owner=%d rc=%d st=0x%02x mode=0x%02x vin=0x%02x src44=0x%02x en=0x%02x\n",
        prefix,
        i40 & 1U, c40, i40, ic40, is40,
        i42 & 1U, (i42 >> 1) & 1U, c42, i42,
        gIrqArmed, gIrqSharedAttached, gStorm.totalIrqs, gStorm.stormEvents,
        gStorm.maskedStorm ? 1U : 0U, gIrqSpurious, static_cast<unsigned long long>(gicCnt),
        p9.ok ? 1U : 0U, p9.apid, p9.owner, p9Rc, p9St, p9Mode, p9Vin, p9Src44, p9En);
    return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
}

static __attribute__((noinline)) unsigned fpHandleGpio(FpSubCmd sub, char *out, unsigned size) {
    if (!fpEnsureGpioMaps()) {
        return static_cast<unsigned>(snprintf(out, size, "ERR FP gpio map failed\n"));
    }
    if (sub == FpSubCmd::GpioStatus || sub == FpSubCmd::GpioVccStatus) {
        return fpFormatGpioStatus(out, size, "FP_GPIO");
    }
    if (sub == FpSubCmd::GpioIrqOn) {
        if (!&armcpu_spi_share || !&armcpu_spi_mask) {
            return static_cast<unsigned>(snprintf(out, size, "ERR FP gpio irq: armcpu_spi_share missing\n"));
        }
        // Phase 1: Disarm & switch GPIO 40 to input pull-up (0x003), letting pad capacitance settle.
        __atomic_store_n(&gIrqArmed, 0U, __ATOMIC_RELEASE);
        mmioWr(gGpio40Win.va, 0x08, 0U);
        mmioWr(gGpio40Win.va, 0x0C, 0U);
        mmioWr(gGpio40Win.va, 0x00, kTlmmGpio40CfgPullUp);
        IOSleep(20);
        // Phase 2: Two-phase Qualcomm TLMM arming (pinctrl-msm.c): use stock LEVEL_HIGH (0x72/0x73)
        // when pin is idle LOW, or POS_EDGE (0x76/0x77) if pin is currently HIGH.
        const bool useLevelHigh = ((mmioRd(gGpio40Win.va, 0x04) & 1U) == 0U);
        const uint32_t icfgDis = f175Gpio40IntrCfg(useLevelHigh, false);
        const uint32_t icfgEn  = f175Gpio40IntrCfg(useLevelHigh, true);
        mmioWr(gGpio40Win.va, 0x08, icfgDis);
        IODelay(200);
        for (unsigned d = 0; d < 4U; ++d) {
            mmioWr(gGpio40Win.va, 0x0C, 0U);
            IODelay(20);
            if ((mmioRd(gGpio40Win.va, 0x0C) & 1U) == 0U) break;
        }
        gStorm.clearStorm();
        if (!gIrqSharedAttached) {
            const IOReturn rc = armcpu_spi_share(kTlmmSummaryIntId, fpGpio40Isr, nullptr);
            if (rc != kIOReturnSuccess) {
                return static_cast<unsigned>(snprintf(out, size, "ERR FP gpio irq share rc=0x%x\n", rc));
            }
            __atomic_store_n(&gIrqSharedAttached, 1U, __ATOMIC_RELEASE);
        }
        __atomic_store_n(&gIrqArmed, 1U, __ATOMIC_RELEASE);
        mmioWr(gGpio40Win.va, 0x08, icfgEn);
        armcpu_spi_mask(kTlmmSummaryIntId, false);
        return fpFormatGpioStatus(out, size, "FP_GPIO_IRQ_ON");
    }
    if (sub == FpSubCmd::GpioIrqOff) {
        __atomic_store_n(&gIrqArmed, 0U, __ATOMIC_RELEASE);
        mmioWr(gGpio40Win.va, 0x08, 0U);
        mmioWr(gGpio40Win.va, 0x0C, 0U);
        mmioWr(gGpio40Win.va, 0x00, kTlmmGpio40CfgPullDown);
        return fpFormatGpioStatus(out, size, "FP_GPIO_IRQ_OFF");
    }
    if (sub == FpSubCmd::GpioIrqClear) {
        const uint32_t savedIcfg = mmioRd(gGpio40Win.va, 0x08);
        mmioWr(gGpio40Win.va, 0x08, savedIcfg & ~1U);
        gStorm.reset();
        gIrqSpurious = 0;
        if (gIrqArmed) {
            mmioWr(gGpio40Win.va, 0x0C, 0U);
            mmioWr(gGpio40Win.va, 0x08, savedIcfg);
        }
        return fpFormatGpioStatus(out, size, "FP_GPIO_IRQ_CLEAR");
    }
    if (sub == FpSubCmd::GpioResetLow || sub == FpSubCmd::GpioResetHigh || sub == FpSubCmd::GpioResetPulse) {
        // GPIO 42 = EGIS_RST (live.dts: pins=gpio42, func=gpio, drv=2mA, bias-disable, OE=bit9=0x200).
        if (sub == FpSubCmd::GpioResetLow) {
            mmioWr(gGpio42Win.va, 0x04, 0U);
            mmioWr(gGpio42Win.va, 0x00, 0x200U);
            return fpFormatGpioStatus(out, size, "FP_GPIO_RST0");
        }
        if (sub == FpSubCmd::GpioResetHigh) {
            mmioWr(gGpio42Win.va, 0x04, 2U);
            mmioWr(gGpio42Win.va, 0x00, 0x200U);
            return fpFormatGpioStatus(out, size, "FP_GPIO_RST1");
        }
        mmioWr(gGpio42Win.va, 0x04, 0U);
        mmioWr(gGpio42Win.va, 0x00, 0x200U);
        IOSleep(10);
        mmioWr(gGpio42Win.va, 0x04, 2U);
        IOSleep(5);
        return fpFormatGpioStatus(out, size, "FP_GPIO_RST_PULSE");
    }
    if (sub == FpSubCmd::GpioVccOn || sub == FpSubCmd::GpioVccOff) {
        const SpmiPpidInfo p9 = fpFindPm8550Gpio9();
        if (!p9.ok || p9.owner != 0) {
            return static_cast<unsigned>(snprintf(out, size,
                "ERR FP gpio vcc refused: ok=%u apid=%d owner=%d (requires EE0)\n",
                p9.ok ? 1U : 0U, p9.apid, p9.owner));
        }
        const int rc = fpDrivePm8550Gpio9Out(p9.apid, sub == FpSubCmd::GpioVccOn);
        if (rc != 0) {
            return static_cast<unsigned>(snprintf(out, size, "ERR FP gpio vcc write rc=%d\n", rc));
        }
        IOSleep(5);
        return fpFormatGpioStatus(out, size, sub == FpSubCmd::GpioVccOn ? "FP_GPIO_VCC_ON" : "FP_GPIO_VCC_OFF");
    }
    return static_cast<unsigned>(snprintf(out, size, "ERR FP gpio unknown\n"));
}

// ============================================================================
// F1-2: UFS Read-Only RPMB Probe
// ============================================================================
static __attribute__((noinline)) unsigned fpHandleRpmb(bool denyTestOnly, char *out, unsigned size) {
    if (!&native_ufs_rpmb_query_desc || !&native_ufs_rpmb_cmd_ro || !&native_ufs_rpmb_stats) {
        return static_cast<unsigned>(snprintf(out, size, "ERR FP rpmb: NativeUfs hooks missing\n"));
    }

    if (denyTestOnly) {
        memset(gRpmbReqBuf, 0, sizeof(gRpmbReqBuf));
        memset(gRpmbReqBuf2, 0, sizeof(gRpmbReqBuf2));
        memset(gRpmbRspBuf, 0, sizeof(gRpmbRspBuf));
        storeBe16(gRpmbReqBuf + 510, kRpmbReqAuthKeyProg); // Type 1
        storeBe16(gRpmbReqBuf2 + 510, kRpmbReqWriteData);  // Type 3
        uint32_t stBefore[7] = {}, stAfter[7] = {}, scsi = 0, sense = 0;
        native_ufs_rpmb_stats(stBefore);
        const int rc1 = native_ufs_rpmb_cmd_ro(gRpmbReqBuf, sizeof(gRpmbReqBuf), gRpmbRspBuf, sizeof(gRpmbRspBuf), &scsi, &sense);
        const int rc3 = native_ufs_rpmb_cmd_ro(gRpmbReqBuf2, sizeof(gRpmbReqBuf2), gRpmbRspBuf, sizeof(gRpmbRspBuf), &scsi, &sense);
        native_ufs_rpmb_stats(stAfter);
        f15SecureZero(gRpmbReqBuf, sizeof(gRpmbReqBuf));
        f15SecureZero(gRpmbReqBuf2, sizeof(gRpmbReqBuf2));
        f15SecureZero(gRpmbRspBuf, sizeof(gRpmbRspBuf));
        return static_cast<unsigned>(snprintf(out, size,
            "FP_RPMB_DENYTEST rc_type1=%d rc_type3=%d deny_before=%u deny_after=%u pass=%u\n",
            rc1, rc3, stBefore[0], stAfter[0],
            (rc1 == kFpErrPerm && rc3 == kFpErrPerm && stAfter[0] == stBefore[0] + 2U) ? 1U : 0U));
    }

    // 1. Query Read Unit Descriptor for W-LUN 0xC4 + Geometry Descriptor for bRPMB_ReadWriteSize.
    uint8_t unitRaw[64] = {}, geomRaw[64] = {};
    uint32_t unitLen = 0, unitResp = 0, geomLen = 0, geomResp = 0;
    const int qUnitRc = native_ufs_rpmb_query_desc(kUfsDescIdnUnit, kUfsWlunRpmb, 0,
                                                   unitRaw, sizeof(unitRaw), &unitLen, &unitResp);
    RpmbUnitDesc udesc = {};
    if (qUnitRc == 0) {
        rpmbParseUnitDescriptor(unitRaw, unitLen, udesc);
    }
    const int qGeomRc = native_ufs_rpmb_query_desc(kUfsDescIdnGeometry, 0x00, 0,
                                                   geomRaw, sizeof(geomRaw), &geomLen, &geomResp);
    const uint32_t maxRwFrames = (qGeomRc == 0 && geomLen > 0x17U) ? geomRaw[0x17U] : 0U;

    // 2. Two consecutive read-only Type 2 (Read Write Counter) probes with distinct nonces -> verify wc1 == wc2.
    uint8_t nonce1[16] = { 0xF1, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD,
                           0x50, 0x44, 0x58, 0x32, 0x33, 0x34, 0x00, 0x01 };
    uint8_t nonce2[16] = { 0xF1, 0x02, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
                           0x50, 0x44, 0x58, 0x32, 0x33, 0x34, 0x00, 0x02 };
    uint32_t scsi1 = 0, sense1 = 0, scsi2 = 0, sense2 = 0;
    RpmbWCounterResult wc1 = {}, wc2 = {};

    rpmbBuildReadWCounterReq(gRpmbReqBuf, nonce1);
    memset(gRpmbRspBuf, 0, sizeof(gRpmbRspBuf));
    const int rc1 = native_ufs_rpmb_cmd_ro(gRpmbReqBuf, sizeof(gRpmbReqBuf), gRpmbRspBuf, sizeof(gRpmbRspBuf), &scsi1, &sense1);
    if (rc1 == 0) rpmbParseWCounterResp(gRpmbRspBuf, nonce1, wc1);

    rpmbBuildReadWCounterReq(gRpmbReqBuf, nonce2);
    memset(gRpmbRspBuf, 0, sizeof(gRpmbRspBuf));
    const int rc2 = native_ufs_rpmb_cmd_ro(gRpmbReqBuf, sizeof(gRpmbReqBuf), gRpmbRspBuf, sizeof(gRpmbRspBuf), &scsi2, &sense2);
    if (rc2 == 0) rpmbParseWCounterResp(gRpmbRspBuf, nonce2, wc2);

    // Zero static buffers before returning (never leak raw RPMB MAC/nonce bytes).
    memset(gRpmbReqBuf, 0, sizeof(gRpmbReqBuf));
    memset(gRpmbRspBuf, 0, sizeof(gRpmbRspBuf));

    uint32_t st[7] = {};
    native_ufs_rpmb_stats(st);
    const unsigned unchanged = (rc1 == 0 && rc2 == 0 && wc1.valid && wc2.valid &&
                                wc1.writeCounter == wc2.writeCounter) ? 1U : 0U;

    int n = snprintf(out, size,
        "FP_RPMB q_unit_rc=%d(resp=%u,len=%u) valid=%u en=%u blksz=%u blkcnt=%llu total_kib=%llu "
        "reg_en=0x%02x r0..3_kib=%u/%u/%u/%u q_geom_rc=%d max_rw=%u\n"
        "FP_RPMB_WC1 rc=%d scsi=0x%x sense=0x%x resp=0x%04x res=0x%04x wc=%u nonce_ok=%u\n"
        "FP_RPMB_WC2 rc=%d scsi=0x%x sense=0x%x resp=0x%04x res=0x%04x wc=%u nonce_ok=%u unchanged=%u\n"
        "FP_RPMB_STATS deny_wr=%u queries=%u reads=%u errs=%u\n",
        qUnitRc, unitResp, unitLen, udesc.valid ? 1U : 0U, udesc.bLUEnable,
        udesc.logicalBlockBytes, static_cast<unsigned long long>(udesc.logicalBlockCount),
        static_cast<unsigned long long>(udesc.totalBytes / 1024ULL),
        udesc.regionEnable, udesc.regionKiB[0], udesc.regionKiB[1], udesc.regionKiB[2], udesc.regionKiB[3],
        qGeomRc, maxRwFrames,
        rc1, scsi1, sense1, wc1.respType, wc1.result, wc1.writeCounter, wc1.nonceMatch ? 1U : 0U,
        rc2, scsi2, sense2, wc2.respType, wc2.result, wc2.writeCounter, wc2.nonceMatch ? 1U : 0U, unchanged,
        st[0], st[1], st[2], st[3]);
    return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
}

// ============================================================================
// F1-3: Minimal SM8550 SHM_BRIDGE + SmcInvoke + keymaster64 0x200/0x205 Probe
// ============================================================================
struct SmcOut {
    int64_t  x0 = -1;
    uint64_t x1 = 0;
    uint64_t x2 = 0;
    uint64_t x3 = 0;
    uint64_t x6 = 0;
    uint32_t resumes = 0;
    uint32_t busyRetries = 0;
};

static SmcOut fpSmcCall(uint64_t fid, uint64_t arginfo,
                        uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    SmcOut out;
    pdx_scm_enter();
    for (uint32_t busy = 0; busy < 40; ++busy) {
        uint64_t curFid = fid;
        uint64_t session = 0;
        uint32_t resumes = 0;
        for (;;) {
            register uint64_t x0 __asm__("x0") = curFid;
            register uint64_t x1 __asm__("x1") = arginfo;
            register uint64_t x2 __asm__("x2") = a0;
            register uint64_t x3 __asm__("x3") = a1;
            register uint64_t x4 __asm__("x4") = a2;
            register uint64_t x5 __asm__("x5") = a3;
            register uint64_t x6 __asm__("x6") = session;
            register uint64_t x7 __asm__("x7") = 0;
            __asm__ volatile("smc #0"
                             : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6), "+r"(x7)
                             :: "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory");
            out.x0 = static_cast<int64_t>(x0);
            out.x1 = x1;
            out.x2 = x2;
            out.x3 = x3;
            out.x6 = x6;
            out.resumes = resumes;
            out.busyRetries = busy;
            if (out.x0 != 1LL || ++resumes > 100000U) break; // QCOM_SCM_INTERRUPTED == 1
            curFid = 1ULL;
            session = x6;
        }
        if (out.x0 != -12LL) break; // QCOM_SCM_V2_EBUSY == -12
        IOSleep(30);
    }
    pdx_scm_exit();
    return out;
}

struct ShmSession {
    IOBufferMemoryDescriptor *desc = nullptr;
    bool     ownsDesc = false;
    bool     isWriteCombine = false;
    uint8_t *va = nullptr;
    uint64_t pa = 0;
    size_t   inBufBytes = kDefaultInBufBytes;
    size_t   outBufBytes = kOutBufBytes;
    size_t   totalBytes = 0;
    uint64_t bridgeHandle = 0;
    bool     bridgeCreated = false;
    bool     usedHypFlag = false;
    SmcOut   enRes = {};
    SmcOut   crRes = {};
    SmcOut   crHypRes = {};
    SmcOut   delRes = {};

    static constexpr size_t kDefaultInBufBytes = 16384U; // 4 pages
    static constexpr size_t kOutBufBytes       = 4096U;  // 1 page

    bool registerBridge() {
        enRes = fpSmcCall(kSmcFidEnableShmBridge, 0, 0, 0, 0, 0);
        uint64_t args[4] = {};
        shmBridgePackArgs(pa, totalBytes, false, args);
        crRes = fpSmcCall(kSmcFidCreateShmBridge, 4, args[0], args[1], args[2], args[3]);
        if (crRes.x0 == 0 && crRes.x1 == 0) {
            bridgeHandle = crRes.x2;
            bridgeCreated = true;
            usedHypFlag = false;
        } else if (crRes.x0 == 0 && crRes.x1 == 15ULL) {
            bridgeHandle = crRes.x2;
            bridgeCreated = false;
            usedHypFlag = false;
        } else {
            shmBridgePackArgs(pa, totalBytes, true, args);
            crHypRes = fpSmcCall(kSmcFidCreateShmBridge, 4, args[0], args[1], args[2], args[3]);
            if (crHypRes.x0 == 0 && crHypRes.x1 == 0) {
                bridgeHandle = crHypRes.x2;
                bridgeCreated = true;
                usedHypFlag = true;
            }
        }
        return true;
    }

    static constexpr uint64_t kContigPhysMask  = 0xfffffff000ULL;
    bool     prepared = false;
    bool     isolatedOnBusy = false;

    bool init(size_t reqInBytes = kDefaultInBufBytes) {
        inBufBytes = reqInBytes;
        outBufBytes = kOutBufBytes;
        const size_t poolBytes = alignUpPage(inBufBytes + outBufBytes);
        desc = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
            kernel_task,
            static_cast<IOOptionBits>(kIODirectionInOut) |
            static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous),
            poolBytes, kContigPhysMask);
        if (!desc) return false;
        if (desc->prepare() != kIOReturnSuccess) {
            desc->release();
            desc = nullptr;
            return false;
        }
        ownsDesc = true;
        prepared = true;
        IOByteCount segLen = 0;
        va = static_cast<uint8_t *>(desc->getBytesNoCopy());
        pa = desc->getPhysicalSegment(0, &segLen, kIOMemoryMapperNone);
        if (!va || !f15IsValidDynamicShmPa(pa, poolBytes) || segLen < poolBytes) {
            desc->complete();
            desc->release();
            desc = nullptr;
            ownsDesc = false;
            prepared = false;
            va = nullptr;
            pa = 0;
            return false;
        }
        totalBytes = poolBytes;
        memset(va, 0, totalBytes);
        cacheCleanInvToPoc(va, totalBytes);
        return registerBridge();
    }

    bool attachExisting(uint8_t *existingVa, uint64_t existingPa, size_t reqInBytes, size_t reqOutBytes, bool wc) {
        if (!existingVa || !f15IsValidDynamicShmPa(existingPa, reqInBytes + reqOutBytes)) return false;
        if ((reqInBytes & 4095U) != 0 || (reqOutBytes & 4095U) != 0) return false;
        desc = nullptr;
        ownsDesc = false;
        prepared = false;
        isWriteCombine = wc;
        va = existingVa;
        pa = existingPa;
        inBufBytes = reqInBytes;
        outBufBytes = reqOutBytes;
        totalBytes = reqInBytes + reqOutBytes;
        if (wc) {
            __asm__ volatile("dsb sy" ::: "memory");
        } else {
            cacheCleanInvToPoc(va, totalBytes);
        }
        return registerBridge();
    }

    void teardown() {
        if (isolatedOnBusy) return;
        if (bridgeCreated) {
            delRes = fpSmcCall(kSmcFidDeleteShmBridge, 1, bridgeHandle, 0, 0, 0);
            if (delRes.x0 != 0) {
                // -EBUSY or TZ pin: isolate physical pages permanently!
                isolatedOnBusy = true;
                return;
            }
            bridgeCreated = false;
        }
        if (va && totalBytes) {
            if (isWriteCombine) {
                wcZero(va, totalBytes);
                __asm__ volatile("dsb sy" ::: "memory");
            } else {
                f15SecureZero(va, totalBytes);
                cacheCleanInvToPoc(va, totalBytes);
            }
        }
        if (ownsDesc && desc) {
            if (prepared) desc->complete();
            desc->release();
        }
        desc = nullptr;
        ownsDesc = false;
        prepared = false;
        isWriteCombine = false;
        va = nullptr;
        pa = 0;
        totalBytes = 0;
    }

    uint8_t *inVa() const { return va; }
    uint64_t inPa() const { return pa; }
    uint8_t *outVa() const { return va + inBufBytes; }
    uint64_t outPa() const { return pa + inBufBytes; }
};

struct InvokeRes {
    int      localRc = 0;
    int64_t  smcX0 = -1;
    uint64_t respType = 0;
    int32_t  invokeRc = -1;
    uint64_t smcData = 0;
    uint32_t cbHandle = 0;
    uint32_t cbOp = 0;
    uint32_t cbCounts = 0;
    uint32_t resumes = 0;
};

static InvokeRes fpSmciInvoke(ShmSession &shm, bool useLegacy,
                              uint32_t tzhandle, uint32_t op, uint32_t counts, SmciArg *args) {
    InvokeRes r;
    size_t reqSz = 0;
    if (shm.isWriteCombine) {
        r.localRc = smciMarshalInWc(tzhandle, op, counts, args, shm.inVa(), shm.inBufBytes, &reqSz);
        if (r.localRc != 0) return r;
        wcZero(shm.outVa(), shm.outBufBytes);
        __asm__ volatile("dsb sy" ::: "memory");
    } else {
        r.localRc = smciMarshalIn(tzhandle, op, counts, args, shm.inVa(), shm.inBufBytes, &reqSz);
        if (r.localRc != 0) return r;
        memset(shm.outVa(), 0, shm.outBufBytes);
        cacheCleanToPoc(shm.inVa(), reqSz);
        cacheCleanToPoc(shm.outVa(), shm.outBufBytes);
    }

    const uint64_t fid = useLegacy ? kSmcFidInvokeLegacy : kSmcFidInvokeSmc;
    const SmcOut s = fpSmcCall(fid, kSmcArgInfoInvoke, shm.inPa(), reqSz, shm.outPa(), shm.outBufBytes);
    if (shm.isWriteCombine) {
        __asm__ volatile("dsb sy" ::: "memory");
    } else {
        cacheCleanInvToPoc(shm.inVa(), reqSz);
        cacheCleanInvToPoc(shm.outVa(), shm.outBufBytes);
    }

    r.smcX0 = s.x0;
    r.respType = s.x1;
    r.invokeRc = static_cast<int32_t>(s.x2);
    r.smcData = s.x3;
    r.resumes = s.resumes;

    if (r.smcX0 == 0 && r.respType == 0 && r.invokeRc == 0) {
        r.localRc = smciUnmarshalOut(shm.inVa(), reqSz, counts, args);
    } else if (r.smcX0 == 0 && r.respType != 0) {
        // Capture callback request header metadata only (12 bytes: handle/op/counts).
        r.cbHandle = loadLe32(shm.outVa() + 0);
        r.cbOp     = loadLe32(shm.outVa() + 4);
        r.cbCounts = loadLe32(shm.outVa() + 8);
    }
    return r;
}

static void fpReleaseObj(ShmSession &shm, bool useLegacy, uint32_t handle) {
    if (handle == kObjNullHandle || handle == kRootEnvHandle) return;
    (void)fpSmciInvoke(shm, useLegacy, handle, kObjOpRelease, 0U, nullptr);
}

static __attribute__((noinline)) unsigned fpHandleSmcProbe(char *out, unsigned size) {
    // 1. Safe SMC availability & TZ feature version checks (zero state mutation).
    const SmcOut avEn  = fpSmcCall(kSmcFidIsCallAvail, 1, 0x02000C1CULL, 0, 0, 0);
    const SmcOut avCr  = fpSmcCall(kSmcFidIsCallAvail, 1, 0x02000C1EULL, 0, 0, 0);
    const SmcOut avI0  = fpSmcCall(kSmcFidIsCallAvail, 1, 0x32000600ULL, 0, 0, 0);
    const SmcOut avI2  = fpSmcCall(kSmcFidIsCallAvail, 1, 0x32000602ULL, 0, 0, 0);
    const SmcOut fv10  = fpSmcCall(kSmcFidGetFeatVer,  1, 10ULL, 0, 0, 0); // TZ feature 10

    // 2. SHM_BRIDGE create + RootEnv->getClientEnv + release + SHM_BRIDGE delete.
    ShmSession shm;
    if (!shm.init()) {
        return static_cast<unsigned>(snprintf(out, size, "ERR FP smc: SHM alloc failed\n"));
    }

    SmciArg envArgs[2] = {};
    envArgs[0].objHandle = kObjNullHandle; // OI[0] = NULL
    const InvokeRes envRes = fpSmciInvoke(shm, false, kRootEnvHandle, kRootEnvOpRegisterAsClient,
                                          smciCountsPack(0, 0, 1, 1), envArgs);
    const uint32_t clientEnv = (envRes.localRc == 0 && envRes.smcX0 == 0 && envRes.respType == 0 && envRes.invokeRc == 0)
                               ? envArgs[1].objHandle : 0U;
    if (clientEnv) fpReleaseObj(shm, false, clientEnv);

    // Also test legacy FID only if cmd=2 failed with SMC error.
    InvokeRes envLegRes = {};
    uint32_t clientEnvLeg = 0;
    if (!clientEnv) {
        envArgs[0] = {};
        envArgs[1] = {};
        envLegRes = fpSmciInvoke(shm, true, kRootEnvHandle, kRootEnvOpRegisterAsClient,
                                 smciCountsPack(0, 0, 1, 1), envArgs);
        clientEnvLeg = (envLegRes.localRc == 0 && envLegRes.smcX0 == 0 && envLegRes.respType == 0 && envLegRes.invokeRc == 0)
                       ? envArgs[1].objHandle : 0U;
        if (clientEnvLeg) fpReleaseObj(shm, true, clientEnvLeg);
    }

    const uint64_t paSaved = shm.pa;
    const uint64_t hSaved = shm.bridgeHandle;
    const bool createdSaved = shm.bridgeCreated;
    const bool hypSaved = shm.usedHypFlag;
    shm.teardown();

    int n = snprintf(out, size,
        "FP_SMC avail: en=%lld/%llu cr=%lld/%llu i0=%lld/%llu i2=%lld/%llu feat10=%lld/0x%llx\n"
        "FP_SHM pa=0x%llx en=%lld/%llu cr=%lld/%llu(h=0x%llx) cr_hyp=%lld/%llu created=%u hyp=%u del=%lld/%llu\n"
        "FP_ENV_I2 lrc=%d smc=%lld rt=%llu inv=%d data=0x%llx env=0x%x cb=%x/%x/%x\n"
        "FP_ENV_I0 lrc=%d smc=%lld rt=%llu inv=%d data=0x%llx env=0x%x cb=%x/%x/%x\n",
        static_cast<long long>(avEn.x0), static_cast<unsigned long long>(avEn.x1),
        static_cast<long long>(avCr.x0), static_cast<unsigned long long>(avCr.x1),
        static_cast<long long>(avI0.x0), static_cast<unsigned long long>(avI0.x1),
        static_cast<long long>(avI2.x0), static_cast<unsigned long long>(avI2.x1),
        static_cast<long long>(fv10.x0), static_cast<unsigned long long>(fv10.x1),
        static_cast<unsigned long long>(paSaved),
        static_cast<long long>(shm.enRes.x0), static_cast<unsigned long long>(shm.enRes.x1),
        static_cast<long long>(shm.crRes.x0), static_cast<unsigned long long>(shm.crRes.x1),
        static_cast<unsigned long long>(hSaved),
        static_cast<long long>(shm.crHypRes.x0), static_cast<unsigned long long>(shm.crHypRes.x1),
        createdSaved ? 1U : 0U, hypSaved ? 1U : 0U,
        static_cast<long long>(shm.delRes.x0), static_cast<unsigned long long>(shm.delRes.x1),
        envRes.localRc, static_cast<long long>(envRes.smcX0), static_cast<unsigned long long>(envRes.respType),
        envRes.invokeRc, static_cast<unsigned long long>(envRes.smcData), clientEnv,
        envRes.cbHandle, envRes.cbOp, envRes.cbCounts,
        envLegRes.localRc, static_cast<long long>(envLegRes.smcX0), static_cast<unsigned long long>(envLegRes.respType),
        envLegRes.invokeRc, static_cast<unsigned long long>(envLegRes.smcData), clientEnvLeg,
        envLegRes.cbHandle, envLegRes.cbOp, envLegRes.cbCounts);
    return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
}

static InvokeRes fpSendQseeComRo(ShmSession &shm, bool useLegacy, uint32_t kmHandle,
                                 const uint8_t *req, size_t reqLen,
                                 uint8_t *rsp, size_t rspLen, uint32_t is64Bit,
                                 uint32_t *outRspActual) {
    InvokeRes r;
    if (outRspActual) *outRspActual = 0;
    if (!req || reqLen < 4 || !rsp || rspLen == 0) {
        r.localRc = kFpErrInval;
        return r;
    }
    // ABSOLUTE KEYMASTER READ-ONLY GUARD: ONLY 0x200 & 0x205!
    const uint32_t cmdId = loadLe32(req);
    if (!kmIsReadOnlyCmd(cmdId)) {
        r.localRc = kFpErrPerm;
        return r;
    }

    uint8_t reqEcho[64] = {};
    const size_t echoCap = reqLen <= sizeof(reqEcho) ? reqLen : sizeof(reqEcho);
    if (reqLen > sizeof(reqEcho)) {
        r.localRc = kFpErrRange;
        return r;
    }
    uint8_t is64Buf[4] = {};
    storeLe32(is64Buf, is64Bit);

    // Exact IQSEEComCompat::sendRequest layout (counts = 0x0424: BI=4, BO=2, OI=4, OO=0):
    //   BI[0]=req, BI[1]=rsp_zero, BI[2]=empty, BI[3]=&is64(4B), BO[0]=req_out, BO[1]=rsp_out, OI[0..3]=NULL(0).
    SmciArg args[10] = {};
    args[0].inPtr = req;       args[0].size = static_cast<uint32_t>(reqLen);
    args[1].inPtr = rsp;       args[1].size = static_cast<uint32_t>(rspLen); // zeroed input rsp buffer
    args[2].inPtr = nullptr;   args[2].size = 0;
    args[3].inPtr = is64Buf;   args[3].size = 4;
    args[4].outPtr = reqEcho;  args[4].size = static_cast<uint32_t>(echoCap);
    args[5].outPtr = rsp;      args[5].size = static_cast<uint32_t>(rspLen);
    args[6].objHandle = kObjNullHandle;
    args[7].objHandle = kObjNullHandle;
    args[8].objHandle = kObjNullHandle;
    args[9].objHandle = kObjNullHandle;

    r = fpSmciInvoke(shm, useLegacy, kmHandle, kQseeComOpSendRequest, kQseeComCounts, args);
    if (outRspActual) *outRspActual = args[5].outSize;
    memset(reqEcho, 0, sizeof(reqEcho));
    return r;
}

static __attribute__((noinline)) unsigned fpHandleKmProbe(int force64Mode, bool useLegacy, char *out, unsigned size) {
    ShmSession shm;
    if (!shm.init()) {
        return static_cast<unsigned>(snprintf(out, size, "ERR FP km: SHM alloc failed\n"));
    }

    uint32_t clientEnv = 0;
    uint32_t appLoader = 0;
    uint32_t kmApp = 0;
    uint32_t appArch = 0;
    uint32_t lookupMode = 0;

    // Step 1: RootEnv (1) -> getClientEnv (op=5, counts=0x1100, OI[0]=0 -> OO[0]=clientEnv)
    SmciArg envArgs[2] = {};
    envArgs[0].objHandle = kObjNullHandle;
    const InvokeRes envRes = fpSmciInvoke(shm, useLegacy, kRootEnvHandle, kRootEnvOpRegisterAsClient,
                                          smciCountsPack(0, 0, 1, 1), envArgs);
    bool envFallbackRoot = false;
    if (envRes.localRc == 0 && envRes.smcX0 == 0 && envRes.respType == 0 && envRes.invokeRc == 0 && envArgs[1].objHandle) {
        clientEnv = envArgs[1].objHandle;
    } else {
        // Fallback: try opening UID 122 directly on RootEnv handle=1 to diagnose permission behavior.
        clientEnv = kRootEnvHandle;
        envFallbackRoot = true;
    }

    // Step 2: IClientEnv::open (op=0, counts=0x1001, BI[0]=uint32(122) -> OO[0]=CQSEEComCompatAppLoader)
    uint8_t uidBuf[4] = {};
    storeLe32(uidBuf, kUidQseeComCompatAppLoader);
    SmciArg ldrArgs[2] = {};
    ldrArgs[0].inPtr = uidBuf;
    ldrArgs[0].size = 4;
    const InvokeRes ldrRes = fpSmciInvoke(shm, useLegacy, clientEnv, kClientEnvOpOpen,
                                          smciCountsPack(1, 0, 0, 1), ldrArgs);
    if (ldrRes.localRc == 0 && ldrRes.smcX0 == 0 && ldrRes.respType == 0 && ldrRes.invokeRc == 0) {
        appLoader = ldrArgs[1].objHandle;
    }

    // Step 3: CQSEEComCompatAppLoader::lookupApp("keymaster64") (op=2; try 0x1011 [libQSEEComAPI], fallback 0x1001 [smcinvoke_dlkm])
    static const char kKmName[] = "keymaster64";
    InvokeRes luRes = {};
    if (appLoader) {
        uint8_t archBuf[4] = {};
        SmciArg luArgs[3] = {};
        luArgs[0].inPtr = reinterpret_cast<const uint8_t *>(kKmName);
        luArgs[0].size = 11; // strlen("keymaster64"), NO NUL (verified in smcinvoke_dlkm.ko & libQSEEComAPI.so)
        luArgs[1].outPtr = archBuf;
        luArgs[1].size = 4;
        luRes = fpSmciInvoke(shm, useLegacy, appLoader, kAppLoaderOpLookupApp,
                             smciCountsPack(1, 1, 0, 1), luArgs);
        if (luRes.localRc == 0 && luRes.smcX0 == 0 && luRes.respType == 0 && luRes.invokeRc == 0 && luArgs[2].objHandle) {
            kmApp = luArgs[2].objHandle;
            appArch = loadLe32(archBuf);
            lookupMode = 0x1011U;
        } else {
            SmciArg luArgs2[2] = {};
            luArgs2[0].inPtr = reinterpret_cast<const uint8_t *>(kKmName);
            luArgs2[0].size = 11;
            const InvokeRes luRes2 = fpSmciInvoke(shm, useLegacy, appLoader, kAppLoaderOpLookupApp,
                                                  smciCountsPack(1, 0, 0, 1), luArgs2);
            if (luRes2.localRc == 0 && luRes2.smcX0 == 0 && luRes2.respType == 0 && luRes2.invokeRc == 0 && luArgs2[1].objHandle) {
                kmApp = luArgs2[1].objHandle;
                appArch = 2;
                lookupMode = 0x1001U;
                luRes = luRes2;
            }
        }
    }

    // Step 4: Send read-only GET_VERSION (0x200) and GET_AUTH_TOKEN_KEY (0x205, {0x205, 2})
    const uint32_t is64 = (force64Mode > 0) ? 1U : (force64Mode == 0) ? 0U : ((appArch == 2U) ? 1U : 0U);
    InvokeRes verInv = {}, keyInv = {};
    uint32_t verRspActual = 0, keyRspActual = 0;
    KmVersionRsp verRsp = {};
    KmAuthKeyRsp keyRsp = {};

    if (kmApp) {
        uint8_t reqVer[8] = {};
        memset(gKmVerRspBuf, 0, sizeof(gKmVerRspBuf));
        size_t reqVerLen = 0;
        kmBuildGetVersionReq(reqVer, sizeof(reqVer), &reqVerLen);
        verInv = fpSendQseeComRo(shm, useLegacy, kmApp, reqVer, reqVerLen,
                                 gKmVerRspBuf, sizeof(gKmVerRspBuf), is64, &verRspActual);
        if (verInv.localRc == 0 && verInv.smcX0 == 0 && verInv.respType == 0 && verInv.invokeRc == 0) {
            kmParseGetVersionRsp(gKmVerRspBuf, verRspActual ? verRspActual : sizeof(gKmVerRspBuf), verRsp);
        }
        f15SecureZero(gKmVerRspBuf, sizeof(gKmVerRspBuf));

        uint8_t reqKey[8] = {};
        size_t reqKeyLen = 0;
        memset(gKmRspBuf, 0, sizeof(gKmRspBuf));
        kmBuildGetAuthTokenKeyReq(reqKey, sizeof(reqKey), &reqKeyLen);
        keyInv = fpSendQseeComRo(shm, useLegacy, kmApp, reqKey, reqKeyLen,
                                 gKmRspBuf, sizeof(gKmRspBuf), is64, &keyRspActual);
        if (keyInv.localRc == 0 && keyInv.smcX0 == 0 && keyInv.respType == 0 && keyInv.invokeRc == 0) {
            kmParseGetAuthTokenKeyRsp(gKmRspBuf, keyRspActual ? keyRspActual : sizeof(gKmRspBuf), keyRsp);
        }
        // SCRUB ALL KEY BYTES IMMEDIATELY - ZERO PLAINTEXT LOGGING OR RETENTION!
        memset(gKmRspBuf, 0, sizeof(gKmRspBuf));
    }

    // Step 5: Cleanly release TZ objects in reverse order, then destroy SHM bridge.
    if (kmApp) fpReleaseObj(shm, useLegacy, kmApp);
    if (appLoader) fpReleaseObj(shm, useLegacy, appLoader);
    if (clientEnv && !envFallbackRoot) fpReleaseObj(shm, useLegacy, clientEnv);
    const bool brCreated = shm.bridgeCreated;
    shm.teardown();

    const unsigned goGate = (kmApp != 0 && keyInv.smcX0 == 0 && keyInv.respType == 0 &&
                             keyInv.invokeRc == 0 && keyRsp.valid && keyRsp.status == 0 &&
                             keyRsp.keyLen > 0 && keyRsp.keyNonZero) ? 1U : 0U;

    int n = snprintf(out, size,
        "FP_KM mode=%s is64=%u shm_en=%lld/%llu shm_cr=%lld/%llu(ok=%u,del=%lld/%llu)\n"
        "FP_KM_STEP1_ENV lrc=%d smc=%lld rt=%llu inv=%d h=0x%x fb=%u cb=%x/%x/%x\n"
        "FP_KM_STEP2_LDR lrc=%d smc=%lld rt=%llu inv=%d h=0x%x cb=%x/%x/%x\n"
        "FP_KM_STEP3_APP lrc=%d smc=%lld rt=%llu inv=%d h=0x%x arch=%u lu=0x%x cb=%x/%x/%x\n"
        "FP_KM_0x200 lrc=%d smc=%lld rt=%llu inv=%d rlen=%u st=%d ver=%u.%u ta=%u.%u cb=%x/%x/%x\n"
        "FP_KM_0x205 lrc=%d smc=%lld rt=%llu inv=%d rlen=%u st=%d koff=%u klen=%u nonzero=%u cb=%x/%x/%x\n"
        "FP_KM_GATE=%s\n",
        useLegacy ? "legacy_0600" : "smc_0602", is64,
        static_cast<long long>(shm.enRes.x0), static_cast<unsigned long long>(shm.enRes.x1),
        static_cast<long long>(shm.crRes.x0), static_cast<unsigned long long>(shm.crRes.x1),
        brCreated ? 1U : 0U,
        static_cast<long long>(shm.delRes.x0), static_cast<unsigned long long>(shm.delRes.x1),
        envRes.localRc, static_cast<long long>(envRes.smcX0), static_cast<unsigned long long>(envRes.respType),
        envRes.invokeRc, clientEnv, envFallbackRoot ? 1U : 0U, envRes.cbHandle, envRes.cbOp, envRes.cbCounts,
        ldrRes.localRc, static_cast<long long>(ldrRes.smcX0), static_cast<unsigned long long>(ldrRes.respType),
        ldrRes.invokeRc, appLoader, ldrRes.cbHandle, ldrRes.cbOp, ldrRes.cbCounts,
        luRes.localRc, static_cast<long long>(luRes.smcX0), static_cast<unsigned long long>(luRes.respType),
        luRes.invokeRc, kmApp, appArch, lookupMode, luRes.cbHandle, luRes.cbOp, luRes.cbCounts,
        verInv.localRc, static_cast<long long>(verInv.smcX0), static_cast<unsigned long long>(verInv.respType),
        verInv.invokeRc, verRspActual, verRsp.status, verRsp.majorVer, verRsp.minorVer,
        verRsp.taMajorVer, verRsp.taMinorVer, verInv.cbHandle, verInv.cbOp, verInv.cbCounts,
        keyInv.localRc, static_cast<long long>(keyInv.smcX0), static_cast<unsigned long long>(keyInv.respType),
        keyInv.invokeRc, keyRspActual, keyRsp.status, keyRsp.keyOffset, keyRsp.keyLen,
        keyRsp.keyNonZero ? 1U : 0U, keyInv.cbHandle, keyInv.cbOp, keyInv.cbCounts,
        goGate ? "PASS_GO" : "FAIL_OR_BLOCKED");
    return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
}

// ============================================================================
// F1.5 Dynamic Physically-Contiguous IOBufferMemoryDescriptor Pool & Live Probe
// (Zero bare fixed physical addresses; 4 MiB firmware staging freed right after
//  UID 3 loadFromBuffer; 4-way local CListenerCBO; 5-step RAII SHM_BRIDGE teardown)
// ============================================================================
static constexpr uint64_t kF15PhysMask = 0xfffffff000ULL;

static F15DmaBuf         gPreallocSlots[kSlotCount] = {};
static volatile uint32_t gEarlyPreallocDone = 0;
static volatile uint32_t gEarlyPreallocMask = 0;
static volatile uint32_t gLiveDescCount     = 0;
static volatile uint32_t gIsolatedPagesCnt  = 0;
static uint32_t          gTaBytes           = 0;
static bool              gTaShaOk           = false;

static int fpHalAllocContig(void *, size_t bytes, F15DmaBuf *outBuf) {
    if (!outBuf || bytes == 0) return kFpErrInval;
    *outBuf = {};
    const size_t aligned = alignUpPage(bytes);
    IOBufferMemoryDescriptor *desc = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task,
        static_cast<IOOptionBits>(kIODirectionInOut) |
        static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous),
        aligned, kF15PhysMask);
    if (!desc) return kFpErrNoMem;
    if (desc->prepare() != kIOReturnSuccess) {
        desc->release();
        return kFpErrNoMem;
    }
    IOByteCount segLen = 0;
    uint8_t *va = static_cast<uint8_t *>(desc->getBytesNoCopy());
    const uint64_t pa = desc->getPhysicalSegment(0, &segLen, kIOMemoryMapperNone);
    if (!va || !f15IsValidDynamicShmPa(pa, aligned) || segLen < aligned) {
        desc->complete();
        desc->release();
        return kFpErrNoMem;
    }
    memset(va, 0, aligned);
    cacheCleanInvToPoc(va, aligned);
    outBuf->handle     = desc;
    outBuf->va         = va;
    outBuf->pa         = pa;
    outBuf->allocBytes = aligned;
    outBuf->prepared   = true;
    __atomic_fetch_add(&gLiveDescCount, 1U, __ATOMIC_RELAXED);
    return 0;
}

static void fpHalFreeContig(void *, F15DmaBuf *buf) {
    if (!buf || !buf->handle || !buf->prepared) return;
    IOBufferMemoryDescriptor *desc = static_cast<IOBufferMemoryDescriptor *>(buf->handle);
    if (buf->va && buf->allocBytes > 0) {
        f15SecureZero(buf->va, buf->allocBytes);
        cacheCleanInvToPoc(buf->va, buf->allocBytes);
    }
    desc->complete();
    desc->release();
    *buf = {};
    __atomic_fetch_sub(&gLiveDescCount, 1U, __ATOMIC_RELAXED);
}

static F15SmcResult fpHalSmcCall(void *, uint64_t fid, uint64_t arginfo,
                                 uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    const SmcOut s = fpSmcCall(fid, arginfo, a0, a1, a2, a3);
    F15SmcResult r;
    r.x0 = s.x0;
    r.x1 = s.x1;
    r.x2 = s.x2;
    r.x3 = s.x3;
    return r;
}

static void fpHalCacheFlush(void *, void *va, size_t len, bool invalidate) {
    if (invalidate) cacheCleanInvToPoc(va, len);
    else cacheCleanToPoc(va, len);
}

static int fpHalRpmbReadRo(void *, const uint8_t *req512, uint32_t reqLen,
                           uint8_t *rspBuf, uint32_t rspLen,
                           uint32_t *outScsi, uint32_t *outSense) {
    if (!&native_ufs_rpmb_cmd_ro) return kFpErrNoDev;
    return native_ufs_rpmb_cmd_ro(req512, reqLen, rspBuf, rspLen, outScsi, outSense);
}

static uint64_t fpHalNowNs(void *) {
    return nowNs();
}

static uint64_t fpHalUtcMs(void *) {
    return 1797696000000ULL + (nowNs() / 1000000ULL);
}

static void fpHalSleepMs(void *, uint32_t ms) {
    if (ms == 0U) return;
    const uint32_t clamped = (ms > kTzcbMaxSleepMs) ? kTzcbMaxSleepMs : ms;
    IOSleep(clamped);
}

static F15HalOps fpMakeHalOps() {
    F15HalOps ops;
    ops.ctx         = nullptr;
    ops.allocContig = &fpHalAllocContig;
    ops.freeContig  = &fpHalFreeContig;
    ops.smcCall     = &fpHalSmcCall;
    ops.cacheFlush  = &fpHalCacheFlush;
    ops.rpmbReadRo  = &fpHalRpmbReadRo;
    ops.nowNs       = &fpHalNowNs;
    ops.utcMs       = &fpHalUtcMs;
    ops.sleepMs     = &fpHalSleepMs;
    return ops;
}

static F2Session *gF2 = nullptr;

static F2Session *fpEnsureF2Session() {
    if (gF2) return gF2;
    void *mem = IOMallocData(sizeof(F2Session));
    if (!mem) return nullptr;
    memset(mem, 0, sizeof(F2Session));
    F2Session *s = static_cast<F2Session *>(mem);
    s->devId0 = 0x06U;
    s->devId1 = 0x11U;
    s->sensorSubtype = kSensorSubtypeEc617;
    s->lastStage = "idle";
    gF2 = s;
    return gF2;
}

static void *fpHalVfsAlloc(void *, size_t bytes) {
    if (bytes == 0U) return nullptr;
    return IOMallocData(bytes);
}

static void fpHalVfsFree(void *, void *ptr, size_t bytes) {
    if (!ptr || bytes == 0U) return;
    IOFreeData(ptr, bytes);
}

static pdxfp::RamVfsAllocOps fpMakeVfsOps() {
    pdxfp::RamVfsAllocOps ops;
    ops.ctx   = nullptr;
    ops.alloc = &fpHalVfsAlloc;
    ops.free  = &fpHalVfsFree;
    return ops;
}

// One-shot secret provisioning once the kernel PRNG had 300 s of interrupts.
static thread_call_t gF3Call;
static void fpArmProvision(unsigned seconds) {
    uint64_t d=0;
    clock_interval_to_deadline(seconds,1000000000U,&d);
    thread_call_enter_delayed(gF3Call,d);
}
static void fpProvision(thread_call_param_t,thread_call_param_t) {
    static unsigned tries;
    if (!IOLockTryLock(gFpLock)) { fpArmProvision(5); return; }
    const int rc=pdx_f3_provision_idle();
    IOLockUnlock(gFpLock);
    if (rc==1 && ++tries<30) fpArmProvision(10);
}
// gFpLock held. Never load into an active TA session or call GK enrollment.
static int fpCheckpoint(F2Session *s,bool save) {
    if (!pdx_f3_available()) return 0;
    static_assert(kGkHandleBytes==f3::handle,"GK ABI");
    if (!save && (s->initialized || s->vfs.stats().fileCount)) return 0;
    uint8_t *buf=static_cast<uint8_t *>(IOMallocData(f3::cap+96));
    if (!buf) return kFpErrNoMem;
    unsigned n=save?f3::pack(s->vfs,s->hasGkHandle?s->gkHandle:nullptr,buf+64):0;
    int rc=(save && !n)?kFpErrIo:pdx_f3_io(save,buf,&n);
    if (!rc && !save && n) {
        s->vfs.init(fpMakeVfsOps());
        if (!f3::unpack(s->vfs,s->gkHandle,buf+64,n)) {
            pdx_f3_quarantine();
            s->vfs.reset();
            s->vfs.seedDefaultDirs();
            f15SecureZero(s->gkHandle,kGkHandleBytes);
            n=0;
        }
        s->hasGkHandle=n && f3::get(buf+64)>0;
    }
    f15SecureZero(buf,f3::cap+96);
    IOFreeData(buf,f3::cap+96);
    return rc?kFpErrIo:0;
}

static int fpHalRpmbVerifyGk22(void *) {
    if (!&native_ufs_rpmb_verify_gk22_magic) return kFpErrNoDev;
    return native_ufs_rpmb_verify_gk22_magic();
}

static int fpHalRpmbSetWriteGate(void *, uint32_t magic, bool enable) {
    if (!&native_ufs_rpmb_set_write_gate) return kFpErrNoDev;
    return native_ufs_rpmb_set_write_gate(magic, enable ? 1U : 0U);
}

static int fpHalRpmbWriteGk(void *, const uint8_t *frames, uint32_t numSectors, uint32_t relWrCount,
                            uint8_t *rsp512, uint32_t *outScsi, uint32_t *outSense) {
    if (!&native_ufs_rpmb_write_gk_guarded) return kFpErrNoDev;
    return native_ufs_rpmb_write_gk_guarded(frames, numSectors, relWrCount, rsp512, outScsi, outSense);
}

static F15HalOps fpMakeF2HalOps() {
    F15HalOps ops = fpMakeHalOps();
    ops.rpmbVerifyGk22   = &fpHalRpmbVerifyGk22;
    ops.rpmbSetWriteGate = &fpHalRpmbSetWriteGate;
    ops.rpmbWriteGk      = &fpHalRpmbWriteGk;
    return ops;
}

static void fpTaFreeLocked() {
    if (gPreallocSlots[kSlotTaStage].prepared) {
        fpHalFreeContig(nullptr, &gPreallocSlots[kSlotTaStage]);
    }
    gTaBytes = 0;
    gTaShaOk = false;
}

static __attribute__((noinline)) int fpReadSingleWCounter(uint8_t tagByte, uint32_t *outWc, bool *outOk) {
    if (outWc) *outWc = 0;
    if (outOk) *outOk = false;
    if (!&native_ufs_rpmb_cmd_ro) return kFpErrNoDev;
    uint8_t nonce[16] = { 0xF1, 0x5B, 0x50, 0x44, 0x58, 0x32, 0x33, 0x34,
                          0x00, 0x15, 0xAA, 0x55, 0x12, 0x34, 0x56, tagByte };
    memset(gRpmbReqBuf, 0, sizeof(gRpmbReqBuf));
    memset(gRpmbRspBuf, 0, sizeof(gRpmbRspBuf));
    uint32_t scsi = 0, sense = 0;
    rpmbBuildReadWCounterReq(gRpmbReqBuf, nonce);
    const int rc = native_ufs_rpmb_cmd_ro(gRpmbReqBuf, sizeof(gRpmbReqBuf), gRpmbRspBuf, sizeof(gRpmbRspBuf), &scsi, &sense);
    RpmbWCounterResult wcr = {};
    if (rc == 0 && rpmbParseWCounterResp(gRpmbRspBuf, nonce, wcr) && wcr.result == 0) {
        if (outWc) *outWc = wcr.writeCounter;
        if (outOk) *outOk = true;
    }
    f15SecureZero(gRpmbReqBuf, sizeof(gRpmbReqBuf));
    f15SecureZero(gRpmbRspBuf, sizeof(gRpmbRspBuf));
    return rc;
}

#if PDX_DEV_DIAG
static __attribute__((noinline)) unsigned fpHandleKmWithTa(char *out, unsigned size) {
    F15DmaBuf &stage = gPreallocSlots[kSlotTaStage];
    if (!stage.prepared || !stage.va || !stage.pa || gTaBytes != kStockEgisapBytes || !gTaShaOk) {
        return static_cast<unsigned>(snprintf(out, size,
            "ERR FP km_ta: stage stock egisap.mbn (%u B, sha256 verified) via FP_PUT first\n",
            kStockEgisapBytes));
    }

    if (!isStockEgisapImage(stage.va + kTaStagePayloadOff, kStockEgisapBytes)) {
        fpTaFreeLocked();
        return static_cast<unsigned>(snprintf(out, size, "ERR FP km_ta: sha256 recheck failed, scrubbed\n"));
    }

    ShmSession shm;
    if (!shm.init()) {
        fpTaFreeLocked();
        return static_cast<unsigned>(snprintf(out, size, "ERR FP km_ta: small SHM alloc failed\n"));
    }
    const uint64_t stagePaSnap = stage.pa;
    ShmSession taShm;
    if (!taShm.attachExisting(stage.va, stage.pa, kTaStageInBufBytes, kTaStageOutBufBytes, false)) {
        shm.teardown();
        fpTaFreeLocked();
        return static_cast<unsigned>(snprintf(out, size, "ERR FP km_ta: ta SHM bridge attach failed\n"));
    }

    uint32_t clientEnv = 0, appLoader122 = 0, appLoader3 = 0, kmApp = 0;
    uint32_t fpHandle = 0, fpLuPreH = 0, fpLuPostH = 0;
    uint32_t kmArch = 0, fpPreArch = 0, fpPostArch = 0;
    uint32_t loadMethod = 0;
    InvokeRes envRes = {}, ldr122Res = {}, kmLuRes = {};
    InvokeRes load122Res = {}, ldr3Res = {}, load3Res = {};
    InvokeRes fpPreRes = {}, verInv = {}, keyInv = {}, unloadRes = {}, fpPostRes = {};
    uint32_t verRspActual = 0, keyRspActual = 0;
    KmVersionRsp verRsp = {};
    KmAuthKeyRsp keyRsp = {};
    char distName[65] = {};

    SmciArg envArgs[2] = {};
    envArgs[0].objHandle = kObjNullHandle;
    envRes = fpSmciInvoke(shm, false, kRootEnvHandle, kRootEnvOpRegisterAsClient,
                          smciCountsPack(0, 0, 1, 1), envArgs);
    if (envRes.localRc == 0 && envRes.smcX0 == 0 && envRes.respType == 0 && envRes.invokeRc == 0) {
        clientEnv = envArgs[1].objHandle;
    }

    if (clientEnv) {
        uint8_t uidBuf[4] = {};
        storeLe32(uidBuf, kUidQseeComCompatAppLoader);
        SmciArg ldrArgs[2] = {};
        ldrArgs[0].inPtr = uidBuf;
        ldrArgs[0].size = 4;
        ldr122Res = fpSmciInvoke(shm, false, clientEnv, kClientEnvOpOpen,
                                 smciCountsPack(1, 0, 0, 1), ldrArgs);
        if (ldr122Res.localRc == 0 && ldr122Res.smcX0 == 0 && ldr122Res.respType == 0 && ldr122Res.invokeRc == 0) {
            appLoader122 = ldrArgs[1].objHandle;
        }
    }

    if (appLoader122) {
        static const char kKmName[] = "keymaster64";
        uint8_t archBuf[4] = {};
        SmciArg luArgs[3] = {};
        luArgs[0].inPtr = reinterpret_cast<const uint8_t *>(kKmName);
        luArgs[0].size = 11;
        luArgs[1].outPtr = archBuf;
        luArgs[1].size = 4;
        kmLuRes = fpSmciInvoke(shm, false, appLoader122, kAppLoaderOpLookupApp,
                               smciCountsPack(1, 1, 0, 1), luArgs);
        if (kmLuRes.localRc == 0 && kmLuRes.smcX0 == 0 && kmLuRes.respType == 0 && kmLuRes.invokeRc == 0) {
            kmApp = luArgs[2].objHandle;
            kmArch = loadLe32(archBuf);
        }
    }

    if (appLoader122 && kmApp) {
        static const char kFpName[] = "fingerprint";
        SmciArg ldArgs[4] = {};
        ldArgs[0].inPtr = stage.va + kTaStagePayloadOff;
        ldArgs[0].size = kStockEgisapBytes;
        ldArgs[1].inPtr = reinterpret_cast<const uint8_t *>(kFpName);
        ldArgs[1].size = 11;
        ldArgs[2].outPtr = reinterpret_cast<uint8_t *>(distName);
        ldArgs[2].size = 64;
        load122Res = fpSmciInvoke(taShm, false, appLoader122, kCompatLoaderOpLoadFromBuf,
                                  smciCountsPack(2, 1, 0, 1), ldArgs);
        if (load122Res.localRc == 0 && load122Res.smcX0 == 0 && load122Res.respType == 0 &&
            load122Res.invokeRc == 0 && ldArgs[3].objHandle) {
            fpHandle = ldArgs[3].objHandle;
            loadMethod = 122U;
            for (unsigned i = 0; i < 64; ++i) {
                const unsigned char c = static_cast<unsigned char>(distName[i]);
                if (c == 0) break;
                if (c < 0x20 || c > 0x7e) distName[i] = '_';
            }
            distName[64] = '\0';
        } else if (clientEnv) {
            uint8_t uid3Buf[4] = {};
            storeLe32(uid3Buf, kUidAppLoader);
            SmciArg l3Args[2] = {};
            l3Args[0].inPtr = uid3Buf;
            l3Args[0].size = 4;
            ldr3Res = fpSmciInvoke(shm, false, clientEnv, kClientEnvOpOpen,
                                   smciCountsPack(1, 0, 0, 1), l3Args);
            if (ldr3Res.localRc == 0 && ldr3Res.smcX0 == 0 && ldr3Res.respType == 0 && ldr3Res.invokeRc == 0) {
                appLoader3 = l3Args[1].objHandle;
            }
            if (appLoader3) {
                SmciArg ld3Args[2] = {};
                ld3Args[0].inPtr = stage.va + 48U;
                ld3Args[0].size = kStockEgisapBytes;
                load3Res = fpSmciInvoke(taShm, false, appLoader3, kAppLoader3OpLoadFromBuffer,
                                        smciCountsPack(1, 0, 0, 1), ld3Args);
                if (load3Res.localRc == 0 && load3Res.smcX0 == 0 && load3Res.respType == 0 &&
                    load3Res.invokeRc == 0 && ld3Args[1].objHandle) {
                    fpHandle = ld3Args[1].objHandle;
                    loadMethod = 3U;
                }
            }
        }
    }

    if (appLoader122 && fpHandle) {
        static const char kFpName[] = "fingerprint";
        uint8_t archBuf[4] = {};
        SmciArg luArgs[3] = {};
        luArgs[0].inPtr = reinterpret_cast<const uint8_t *>(kFpName);
        luArgs[0].size = 11;
        luArgs[1].outPtr = archBuf;
        luArgs[1].size = 4;
        fpPreRes = fpSmciInvoke(shm, false, appLoader122, kAppLoaderOpLookupApp,
                                smciCountsPack(1, 1, 0, 1), luArgs);
        if (fpPreRes.localRc == 0 && fpPreRes.smcX0 == 0 && fpPreRes.respType == 0 && fpPreRes.invokeRc == 0) {
            fpLuPreH = luArgs[2].objHandle;
            fpPreArch = loadLe32(archBuf);
        }
        if (fpLuPreH) {
            fpReleaseObj(shm, false, fpLuPreH);
            fpLuPreH = 0;
        }
    }

    if (kmApp && fpHandle) {
        const uint32_t is64 = (kmArch == 2U) ? 1U : 0U;
        uint8_t reqVer[8] = {};
        memset(gKmVerRspBuf, 0, sizeof(gKmVerRspBuf));
        size_t reqVerLen = 0;
        kmBuildGetVersionReq(reqVer, sizeof(reqVer), &reqVerLen);
        verInv = fpSendQseeComRo(shm, false, kmApp, reqVer, reqVerLen,
                                 gKmVerRspBuf, sizeof(gKmVerRspBuf), is64, &verRspActual);
        if (verInv.localRc == 0 && verInv.smcX0 == 0 && verInv.respType == 0 && verInv.invokeRc == 0) {
            kmParseGetVersionRsp(gKmVerRspBuf, verRspActual ? verRspActual : sizeof(gKmVerRspBuf), verRsp);
        }
        f15SecureZero(gKmVerRspBuf, sizeof(gKmVerRspBuf));

        uint8_t reqKey[8] = {};
        size_t reqKeyLen = 0;
        memset(gKmRspBuf, 0, sizeof(gKmRspBuf));
        kmBuildGetAuthTokenKeyReq(reqKey, sizeof(reqKey), &reqKeyLen);
        keyInv = fpSendQseeComRo(shm, false, kmApp, reqKey, reqKeyLen,
                                 gKmRspBuf, sizeof(gKmRspBuf), is64, &keyRspActual);
        if (keyInv.localRc == 0 && keyInv.smcX0 == 0 && keyInv.respType == 0 && keyInv.invokeRc == 0) {
            kmParseGetAuthTokenKeyRsp(gKmRspBuf, keyRspActual ? keyRspActual : sizeof(gKmRspBuf), keyRsp);
        }
        f15SecureZero(gKmRspBuf, sizeof(gKmRspBuf));
    }

    if (fpHandle) {
        if (loadMethod == 3U) {
            unloadRes = fpSmciInvoke(shm, false, fpHandle, kAppCtrlOpUnload, 0U, nullptr);
        }
        fpReleaseObj(shm, false, fpHandle);
        fpHandle = 0;

        if (appLoader122) {
            static const char kFpName[] = "fingerprint";
            uint8_t archBuf[4] = {};
            SmciArg luArgs[3] = {};
            luArgs[0].inPtr = reinterpret_cast<const uint8_t *>(kFpName);
            luArgs[0].size = 11;
            luArgs[1].outPtr = archBuf;
            luArgs[1].size = 4;
            fpPostRes = fpSmciInvoke(shm, false, appLoader122, kAppLoaderOpLookupApp,
                                     smciCountsPack(1, 1, 0, 1), luArgs);
            if (fpPostRes.localRc == 0 && fpPostRes.smcX0 == 0 && fpPostRes.respType == 0 && fpPostRes.invokeRc == 0) {
                fpLuPostH = luArgs[2].objHandle;
                fpPostArch = loadLe32(archBuf);
                if (fpLuPostH) fpReleaseObj(shm, false, fpLuPostH);
            }
        }
    }

    if (kmApp) fpReleaseObj(shm, false, kmApp);
    if (appLoader3) fpReleaseObj(shm, false, appLoader3);
    if (appLoader122) fpReleaseObj(shm, false, appLoader122);
    if (clientEnv) fpReleaseObj(shm, false, clientEnv);

    const bool taBrOk = taShm.bridgeCreated;
    const SmcOut taCr = taShm.crRes;
    taShm.teardown();
    const SmcOut taDel = taShm.delRes;
    shm.teardown();
    if (!taShm.isolatedOnBusy) {
        fpTaFreeLocked();
    } else {
        __atomic_fetch_add(&gIsolatedPagesCnt, 1U, __ATOMIC_RELAXED);
        gPreallocSlots[kSlotTaStage] = {};
        gTaBytes = 0;
        gTaShaOk = false;
    }

    const unsigned goGate = (kmApp != 0 && loadMethod != 0 && keyInv.smcX0 == 0 &&
                             keyInv.respType == 0 && keyInv.invokeRc == 0 &&
                             keyRsp.valid && keyRsp.status == 0 &&
                             keyRsp.keyLen > 0 && keyRsp.keyNonZero) ? 1U : 0U;

    int n = snprintf(out, size,
        "FP_KM_TA pa=0x%llx ta_shm_cr=%lld/%llu(hyp=%lld/%llu,ok=%u,del=%lld/%llu) env=0x%x ldr122=0x%x km=0x%x(arch=%u)\n"
        "FP_TA_LOAD122 lrc=%d smc=%lld rt=%llu inv=%d res=%u cb=%x/%x/%x dist=%s\n"
        "FP_TA_LOAD3 ldr3=%d/0x%x lrc=%d smc=%lld rt=%llu inv=%d res=%u method=%u\n"
        "FP_TA_LOOKUP pre_inv=%d(arch=%u) unload_inv=%d post_inv=%d(arch=%u)\n"
        "FP_KM_0x200 lrc=%d smc=%lld rt=%llu inv=%d rlen=%u st=%d ver=%u.%u ta=%u.%u\n"
        "FP_KM_0x205 lrc=%d smc=%lld rt=%llu inv=%d rlen=%u st=%d koff=%u klen=%u nonzero=%u\n"
        "FP_KM_TA_GATE=%s\n",
        static_cast<unsigned long long>(stagePaSnap),
        static_cast<long long>(taCr.x0), static_cast<unsigned long long>(taCr.x1),
        static_cast<long long>(taShm.crHypRes.x0), static_cast<unsigned long long>(taShm.crHypRes.x1),
        taBrOk ? 1U : 0U,
        static_cast<long long>(taDel.x0), static_cast<unsigned long long>(taDel.x1),
        clientEnv, appLoader122, kmApp, kmArch,
        load122Res.localRc, static_cast<long long>(load122Res.smcX0), static_cast<unsigned long long>(load122Res.respType),
        load122Res.invokeRc, load122Res.resumes, load122Res.cbHandle, load122Res.cbOp, load122Res.cbCounts,
        distName[0] ? distName : "-",
        ldr3Res.invokeRc, appLoader3,
        load3Res.localRc, static_cast<long long>(load3Res.smcX0), static_cast<unsigned long long>(load3Res.respType),
        load3Res.invokeRc, load3Res.resumes, loadMethod,
        fpPreRes.invokeRc, fpPreArch, unloadRes.invokeRc, fpPostRes.invokeRc, fpPostArch,
        verInv.localRc, static_cast<long long>(verInv.smcX0), static_cast<unsigned long long>(verInv.respType),
        verInv.invokeRc, verRspActual, verRsp.status, verRsp.majorVer, verRsp.minorVer,
        verRsp.taMajorVer, verRsp.taMinorVer,
        keyInv.localRc, static_cast<long long>(keyInv.smcX0), static_cast<unsigned long long>(keyInv.respType),
        keyInv.invokeRc, keyRspActual, keyRsp.status, keyRsp.keyOffset, keyRsp.keyLen,
        keyRsp.keyNonZero ? 1U : 0U,
        goGate ? "PASS_GO" : "FAIL_OR_BLOCKED");
    return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
}

static __attribute__((noinline)) unsigned fpHandleF15b(char *out, unsigned size) {
    if (gF175Touch.armed) {
        (void)gF175Touch.disarm();
    }
    F15DmaBuf &stageSlot = gPreallocSlots[kSlotTaStage];
    if (!stageSlot.prepared || !stageSlot.va || !stageSlot.pa || gTaBytes != kStockEgisapBytes || !gTaShaOk) {
        return static_cast<unsigned>(snprintf(out, size,
            "ERR FP f15: stage stock egisap.mbn (%u B, sha256 verified) via FP_PUT first\n",
            kStockEgisapBytes));
    }

    if (!isStockEgisapImage(stageSlot.va + kTaStagePayloadOff, kStockEgisapBytes)) {
        fpTaFreeLocked();
        return static_cast<unsigned>(snprintf(out, size, "ERR FP f15: sha256 recheck failed, scrubbed\n"));
    }

    uint32_t ufsPre[7] = {}, ufsPost[7] = {};
    if (&native_ufs_rpmb_stats) native_ufs_rpmb_stats(ufsPre);

    uint32_t wcPre = 0, wcPost = 0;
    bool wcPreOk = false, wcPostOk = false;
    const int wcPreRc = fpReadSingleWCounter(0xA1U, &wcPre, &wcPreOk);

    const uint32_t descsPre = __atomic_load_n(&gLiveDescCount, __ATOMIC_RELAXED);
    const uint64_t stagePaSnap = stageSlot.pa;

    // Transfer ownership of early-preallocated contiguous buffers into BSS gF15Orch
    // (0 bytes of large orchestrator/scratch structs on the XNU 16 KiB kernel thread stack!).
    F15DmaBuf localPre[kSlotCount] = {};
    for (uint16_t i = 0; i < kSlotCount; ++i) {
        localPre[i] = gPreallocSlots[i];
        gPreallocSlots[i] = {};
    }
    gTaBytes = 0;
    gTaShaOk = false;

    F15Orchestrator &orch = gF15Orch;
    orch.resetInPlace(fpMakeHalOps());

    // Gate 1: UID 3 loadFromBuffer + immediate 4 MiB staging SHM_BRIDGE delete & page release + getAppObject -> EgisComm
    const uint8_t *stagedPtr = localPre[kSlotTaStage].va + kTaStagePayloadOff;
    const int g1Rc = orch.runGate1LoadUid3AndEgisComm(
        stagedPtr, kStockEgisapBytes,
        &localPre[kSlotCmd],
        &localPre[kSlotTaStage]);

    // Register 4x UID 87 CListenerCBO listeners (0x2000 0x6400B RO mode=1, 0x0a 0x5000B, 0x7000 0x7e000B, 0x0b 0x5000B)
    int regRc = -1;
    uint64_t lstnrPa[4] = {};
    size_t   lstnrSz[4] = {};
    uint32_t lstnrRegH[4] = {};
    if (g1Rc == 0) {
        regRc = orch.registerAll4Listeners(
            &localPre[kSlotRpmb],
            &localPre[kSlotFs],
            &localPre[kSlotGpfs],
            &localPre[kSlotTime]);
        for (uint16_t k = 0; k < 4U; ++k) {
            const uint16_t si = static_cast<uint16_t>(kSlotRpmb + k);
            lstnrPa[k]   = orch.slots[si].dma.pa;
            lstnrSz[k]   = orch.slots[si].dma.allocBytes;
            lstnrRegH[k] = orch.slots[si].regServiceObj;
        }
    }
    // Free any unconsumed prealloc buffers if an early error aborted before slot adoption
    for (uint16_t si = 0; si < kSlotCount; ++si) {
        if (localPre[si].prepared) {
            fpHalFreeContig(nullptr, &localPre[si]);
        }
    }

    // Gate 2: keymaster64 0x205 -> 152 B envelope (0 plaintext log) -> EgisComm 0x6000 TLV 0x21040105 -> init_hmac_key
    int g2Rc = -1;
    if (g1Rc == 0 && regRc == 0) {
        g2Rc = orch.runGate2UnsealHmacKey();
    }

    // Gate 3: CBOR GK_NEW_VERIFY (0x21002, uid=0x7e000001) -> capture 'GK22' exact physical blocks (only if Gate 2 == 0!)
    int g3Rc = -1;
    if (g1Rc == 0 && regRc == 0 && g2Rc == 0 && orch.gate2InitHmacRet == 0) {
        g3Rc = orch.runGate3CaptureGk22Sectors();
    }

    // Gate 4: 5-step deterministic RAII SHM_BRIDGE teardown
    const int g4Rc = orch.teardown5Step();
    if (orch.pinnedLeakAlertCnt > 0 || orch.ebusyIsolatedCnt > 0) {
        __atomic_fetch_add(&gIsolatedPagesCnt, orch.pinnedLeakAlertCnt + orch.ebusyIsolatedCnt, __ATOMIC_RELAXED);
    }

    // Gate 5: Post-probe RPMB Write Counter & NativeUfs deny_wr delta check
    const int wcPostRc = fpReadSingleWCounter(0xB2U, &wcPost, &wcPostOk);
    if (&native_ufs_rpmb_stats) native_ufs_rpmb_stats(ufsPost);

    const uint32_t descsPost     = __atomic_load_n(&gLiveDescCount, __ATOMIC_RELAXED);
    const uint32_t ufsDenyDelta  = ufsPost[0] - ufsPre[0];
    const uint32_t ufsRdDelta    = ufsPost[2] - ufsPre[2];
    const uint32_t ufsErrDelta   = ufsPost[3] - ufsPre[3];
    const int32_t  wcDelta       = static_cast<int32_t>(wcPost) - static_cast<int32_t>(wcPre);

    const bool redline6 = (g1Rc == 0 && orch.gate2Km205Rc == 0 &&
                           orch.gate2EgisTransportRc == 0 && orch.gate2InitHmacRet != 0);
    const bool allPass = (g1Rc == 0 && orch.stageReleasedImmediate && orch.stageDelRc == 0 &&
                          regRc == 0 &&
                          g2Rc == 0 && orch.gate2InitHmacRet == 0 &&
                          g3Rc == 0 && orch.gate3HasGkRead && orch.rpmb.denyWriteCnt == 0U &&
                          g4Rc == 0 && orch.totalActiveBridges() == 0U &&
                          orch.totalActiveMapRefs() == 0U && orch.pinnedLeakAlertCnt == 0U &&
                          orch.ebusyIsolatedCnt == 0U && descsPost == 0U &&
                          wcPreRc == 0 && wcPostRc == 0 && wcPreOk && wcPostOk &&
                          wcPre == wcPost && ufsDenyDelta == 0U);

    int n = snprintf(out, size,
        "FP_F15_PRE early_mask=0x%x descs_pre=%u ta_pa=0x%llx wc_pre=%u(rc=%d,ok=%u) ufs_deny_pre=%u\n"
        "FP_F15_G1 rc=%d stage_del=%lld stage_freed=%u br_cr=%u\n"
        "FP_F15_LSTNR reg_rc=%d h=[0x%x,0x%x,0x%x,0x%x] pa=[0x%llx,0x%llx,0x%llx,0x%llx] sz=[0x%zx,0x%zx,0x%zx,0x%zx]\n"
        "FP_F15_G2 rc=%d km205_rc=%d st=%d klen=%u nz=%u egis_tr=%d init_hmac_ret=%d\n"
        "FP_F15_G3 rc=%d km200_rc=%d gk21002_tr=%d gk_err=%d spans=%u->%u gk_has_rd=%u gk_blk=%u..%u(cnt=%u) "
        "parti_gk=%u(%u..%u) rpmb_init=%u rpmb_wc=%u rpmb_rd=%u parti_cfg=%u lstnr_deny_wr=%u\n",
        __atomic_load_n(&gEarlyPreallocMask, __ATOMIC_RELAXED), descsPre,
        static_cast<unsigned long long>(stagePaSnap),
        wcPre, wcPreRc, wcPreOk ? 1U : 0U, ufsPre[0],
        g1Rc, static_cast<long long>(orch.stageDelRc), orch.stageReleasedImmediate ? 1U : 0U, orch.createdBridgesCnt,
        regRc, lstnrRegH[0], lstnrRegH[1], lstnrRegH[2], lstnrRegH[3],
        static_cast<unsigned long long>(lstnrPa[0]), static_cast<unsigned long long>(lstnrPa[1]),
        static_cast<unsigned long long>(lstnrPa[2]), static_cast<unsigned long long>(lstnrPa[3]),
        lstnrSz[0], lstnrSz[1], lstnrSz[2], lstnrSz[3],
        g2Rc, orch.gate2Km205Rc, orch.gate2Km205Status, orch.gate2Km205Len,
        orch.gate2Km205NonZero ? 1U : 0U, orch.gate2EgisTransportRc, orch.gate2InitHmacRet,
        g3Rc, orch.gate3KmVerRc, orch.gate3GkTransportRc, orch.gate3GkVerifyErr,
        orch.gate3SpansBeforeGk, orch.gate3SpansAfterGk, orch.gate3HasGkRead ? 1U : 0U,
        orch.gate3GkMinBlock, orch.gate3GkMaxBlock, orch.gate3GkBlockTotal,
        orch.rpmb.foundGk22InPartiTbl ? 1U : 0U, orch.rpmb.partiGk22Start, orch.rpmb.partiGk22End,
        orch.rpmb.initCalls, orch.rpmb.wcounterReads, orch.rpmb.dataReadCalls,
        orch.rpmb.partiCfgCalls, orch.rpmb.denyWriteCnt);

    if (n > 0 && static_cast<unsigned>(n) < size) {
        n += snprintf(out + n, size - static_cast<unsigned>(n), "FP_F15_SPANS n=%u", orch.rpmb.spanCount);
        for (uint32_t i = 0; i < orch.rpmb.spanCount && n > 0 && static_cast<unsigned>(n) < size; ++i) {
            const char *tag = (i >= orch.gate3SpansBeforeGk) ? "GK:" : "INIT:";
            const char *mtag = orch.rpmb.spans[i].hasGk22Magic ? "[GK22]" : "";
            n += snprintf(out + n, size - static_cast<unsigned>(n), " %s%u+%u%s",
                          tag, orch.rpmb.spans[i].startBlock, orch.rpmb.spans[i].blockCount, mtag);
        }
        if (n > 0 && static_cast<unsigned>(n) < size) {
            n += snprintf(out + n, size - static_cast<unsigned>(n), "\n");
        }
    }

    if (n > 0 && static_cast<unsigned>(n) < size) {
        n += snprintf(out + n, size - static_cast<unsigned>(n),
            "FP_F15_G4 td_rc=%d post_lu_inv=%d br_cr=%u br_del=%u br_act=%u tz_ref_cnt=%u "
            "pinned=%u ebusy_iso=%u descs_post=%u cb_tot=%u tzcb=[%u,%u,%u] pb_rel=%u cb_inv=[%u,%u,%u,%u] "
            "unk_lstnr=%u unk_h=%u mal_cb=%u last_err=[0x%x/0x%x/%lld/%llu/%d]\n"
            "FP_F15_G5 wc_pre=%u wc_post=%u(rc=%d,ok=%u) wc_delta=%d ufs_deny_delta=%u ufs_rd_delta=%u ufs_err_delta=%u\n"
            "FP_F15_GATE=%s\n",
            g4Rc, orch.gate4PostLookupInv, orch.createdBridgesCnt, orch.deletedBridgesCnt,
            orch.totalActiveBridges(), orch.totalActiveMapRefs(),
            orch.pinnedLeakAlertCnt, orch.ebusyIsolatedCnt, descsPost,
            orch.totalCallbacks,
            orch.tzcbMapCnt, orch.tzcbYieldCnt, orch.tzcbSleepCnt, orch.piggybackRelCnt,
            orch.slots[kSlotRpmb].cbInvokes, orch.slots[kSlotFs].cbInvokes,
            orch.slots[kSlotGpfs].cbInvokes, orch.slots[kSlotTime].cbInvokes,
            orch.unknownListenerCnt, orch.unknownTzcbHandleCnt, orch.malformedTzcbCnt,
            orch.lastErrHandle, orch.lastErrOp,
            static_cast<long long>(orch.lastErrSmcX0),
            static_cast<unsigned long long>(orch.lastErrRespType),
            orch.lastErrInvokeRc,
            wcPre, wcPost, wcPostRc, wcPostOk ? 1U : 0U, wcDelta,
            ufsDenyDelta, ufsRdDelta, ufsErrDelta,
            allPass ? "PASS_GO" : (redline6 ? "REDLINE_6_STOP" : "FAIL_STOP"));
    }

    return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
}
#endif

// ============================================================================
// F1.75: First pm_humu_bob1 (3.80 V) Power-Up, Read-Only QUP1_SE2 Parent AHB
//        CBCR Verification, 5x TZ QUP1_SE2 SPI EgisTec Chip ID & Self-Test,
//        and Part 2 Touch / Power-Key Coexistence Session
// ============================================================================
static constexpr uint64_t kFpCmdDbPa     = 0x81C60000ULL;
static constexpr size_t   kFpCmdDbBytes  = 0x00020000U;

static MmioWin            gGccQup1CbcrWin;
static volatile uint32_t  gFpBob1VrmAddr = 0U;
static volatile uint32_t  gFpBob1AckedMv = kBob1DefaultMv;

static __attribute__((noinline)) int fpResolveBob1VrmAddr() {
    if (__atomic_load_n(&gFpBob1VrmAddr, __ATOMIC_ACQUIRE) != 0U) return 0;
    MmioWin dbWin = {};
    if (!mapMmioRo(dbWin, kFpCmdDbPa, kFpCmdDbBytes)) return kFpErrNoMem;
    IOBufferMemoryDescriptor *dbDesc = IOBufferMemoryDescriptor::withCapacity(kFpCmdDbBytes, kIODirectionInOut);
    if (!dbDesc) {
        unmapMmio(dbWin);
        return kFpErrNoMem;
    }
    uint8_t *dbCopy = static_cast<uint8_t *>(dbDesc->getBytesNoCopy());
    if (!dbCopy) {
        dbDesc->release();
        unmapMmio(dbWin);
        return kFpErrNoMem;
    }
    for (size_t off = 0; off < kFpCmdDbBytes; off += 4U) {
        const uint32_t w = mmioRd(dbWin.va, static_cast<uint32_t>(off));
        memcpy(dbCopy + off, &w, 4U);
    }
    QcomRpmhResource res = {};
    const int frc = qcom_cmd_db_find(dbCopy, kFpCmdDbBytes, kBob1RailName, &res);
    dbDesc->release();
    unmapMmio(dbWin);
    if (frc != 0 || res.address == 0U) return kFpErrNoDev;
    __atomic_store_n(&gFpBob1VrmAddr, res.address, __ATOMIC_RELEASE);
    return 0;
}

static int fpHalReadAhbCbcr(void *, uint32_t *outMAhb, uint32_t *outSAhb) {
    if (!outMAhb || !outSAhb) return kFpErrInval;
    if (f175CheckMmioAccess(kGccQupv3Wrap1CbcrPagePa, kGccQupv3Wrap1CbcrPageBytes, false) != 0) {
        return kFpErrPerm;
    }
    if (!mapMmioRo(gGccQup1CbcrWin, kGccQupv3Wrap1CbcrPagePa, kGccQupv3Wrap1CbcrPageBytes)) {
        return kFpErrNoMem;
    }
    *outMAhb = mmioRd(gGccQup1CbcrWin.va, kGccQupv3Wrap1MAhbCbcrOff);
    *outSAhb = mmioRd(gGccQup1CbcrWin.va, kGccQupv3Wrap1SAhbCbcrOff);
    return 0;
}

static int fpHalVoteRailUv(void *, const char *rail, uint32_t uv, bool enabled) {
    const int vrc = f175ValidateRailVote(rail, uv, enabled);
    if (vrc != 0) return vrc;
    if (!&sony_shared_vote) return kFpErrNoDev;
    const int arc = fpResolveBob1VrmAddr();
    if (arc != 0) return arc;
    // pm_humu_bob1 (<0x2ee>, VRM 0x40000) is shared with wcd938x cdc-vdd-mic-bias-supply
    // (qcom,init-voltage = 3.40 V). On SM8550, SonyVotes' AMC Read sees boot AP shadow {0,0,0},
    // so passing enabled=false would write VRM ENABLE=0 (0x40004 <- 0). Always clamp client 7
    // release back to the 3.40 V (3,400,000 uV) default floor so wcd938x mic-bias never drops!
    const uint32_t targetUv = enabled ? uv : kBob1MinAllowedUv;
    const int rc = sony_shared_vote(kSonySharedClientFp, rail, kBob1VoteMode, targetUv, true);
    if (rc != 0) {
        return (rc > 0) ? -rc : rc;
    }
    __atomic_store_n(&gFpBob1AckedMv, (targetUv + 999U) / 1000U, __ATOMIC_RELEASE);
    return 0;
}

static int fpHalReadBob1Mv(void *, uint32_t *outMv) {
    if (!outMv) return kFpErrInval;
    *outMv = 0U;
    if (!&native_sony_shared_resources_init) return kFpErrNoDev;
    const int e = native_sony_shared_resources_init();
    if (e != 0) return (e > 0) ? -e : e;
    const int arc = fpResolveBob1VrmAddr();
    if (arc != 0) return arc;
    // SM8550 RSC DRV 2 AMC Read (write=false) on VRM 0x40000 returns only static boot AP shadow (0),
    // while sony_shared_vote synchronously awaits RSC DRV 2 hardware completion IRQ + CMD_COMPLETE
    // (0x10100) ACK on every AMC Write before updating gFpBob1AckedMv.
    *outMv = __atomic_load_n(&gFpBob1AckedMv, __ATOMIC_ACQUIRE);
    return 0;
}

static int fpHalSetPm8550Gpio9(void *, bool high) {
    const SpmiPpidInfo p9 = fpFindPm8550Gpio9();
    if (!p9.ok || p9.owner != 0) return kFpErrPerm;
    return fpDrivePm8550Gpio9Out(p9.apid, high);
}

static int fpHalSetTlmmGpio42(void *, bool high) {
    if (!fpEnsureGpioMaps()) return kFpErrNoMem;
    mmioWr(gGpio42Win.va, 0x04, high ? 2U : 0U);
    mmioWr(gGpio42Win.va, 0x00, 0x200U);
    return 0;
}

static int fpHalPrepGpio40Input(void *) {
    if (!fpEnsureGpioMaps()) return kFpErrNoMem;
    // Configure GPIO 40 as clean input pull-up (stock sm_gpio_40_input_pull_up = 0x003) with TLMM IRQ
    // masked so TZ WOT detect-mode arming (0x0020 -> 0x0021(0x09)) settles without polluting counters.
    __atomic_store_n(&gF175TouchIrqHook, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&gIrqArmed, 0U, __ATOMIC_RELEASE);
    mmioWr(gGpio40Win.va, 0x08, 0U);
    mmioWr(gGpio40Win.va, 0x0C, 0U);
    mmioWr(gGpio40Win.va, 0x00, kTlmmGpio40CfgPullUp);
    return 0;
}

static int fpHalSetGpio40Irq(void *, bool enable, bool resetCounters, bool levelHigh) {
    if (!fpEnsureGpioMaps()) return kFpErrNoMem;
    // Always disarm software gates and clear both EN & RAW_EN before changing TLMM pin/trigger config.
    __atomic_store_n(&gF175TouchIrqHook, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&gIrqArmed, 0U, __ATOMIC_RELEASE);
    mmioWr(gGpio40Win.va, 0x08, 0U);
    mmioWr(gGpio40Win.va, 0x0C, 0U);
    if (!enable) {
        // P1-2 (stock et603_int::do_egisfp_power_onoff "egis_irq_low" / bix_agent::ree_uninit_hw):
        // Restore GPIO 40 TLMM_GPIO_CFG (0x00) to boot default 0x001 (input PULL_DOWN) so unpowered
        // sensor ESD diodes have zero pull-up back-powering path.
        mmioWr(gGpio40Win.va, 0x00, kTlmmGpio40CfgPullDown);
        if (resetCounters) {
            gStorm.reset();
            gIrqSpurious = 0;
            gF175Touch.ring.reset();
        }
        return 0;
    }
    if (!&armcpu_spi_share || !&armcpu_spi_mask) return kFpErrNoDev;
    // Phase 1: Ensure GPIO 40 is input pull-up (0x003, sm_gpio_40_input_pull_up) and let pad +
    // ET613 post-POR/WOT INT settle before programming TLMM trigger config.
    const uint32_t prevCfg = mmioRd(gGpio40Win.va, 0x00);
    mmioWr(gGpio40Win.va, 0x00, kTlmmGpio40CfgPullUp);
    IOSleep((prevCfg != kTlmmGpio40CfgPullUp) ? 50 : 10);

    // Phase 2: Two-phase Qualcomm TLMM arming (pinctrl-msm.c):
    //   - TZ WOT (levelHigh=true): stock et603_int LEVEL_TRIGGER_HIGH (0x72 dis / 0x73 en).
    //     Refuse to arm if GPIO 40 is currently HIGH (finger not yet lifted) instead of silently
    //     swallowing the level or triggering an immediate storm: return -EBUSY with irq_armed=0!
    //   - Raw GPIO (levelHigh=false): POS_EDGE (0x76 dis / 0x77 en) so idle Hi-Z PULL_UP
    //     (gpio40_lvl==1 without WOT detect_mode) produces zero false triggers.
    if (levelHigh && (mmioRd(gGpio40Win.va, 0x04) & 1U) != 0U) {
        return kFpErrBusy;
    }
    const uint32_t icfgDis = f175Gpio40IntrCfg(levelHigh, false);
    const uint32_t icfgEn  = f175Gpio40IntrCfg(levelHigh, true);
    mmioWr(gGpio40Win.va, 0x08, icfgDis);
    IODelay(200);
    for (unsigned d = 0; d < 4U; ++d) {
        mmioWr(gGpio40Win.va, 0x0C, 0U);
        IODelay(20);
        if ((mmioRd(gGpio40Win.va, 0x0C) & 1U) == 0U) break;
    }
    if (levelHigh && (((mmioRd(gGpio40Win.va, 0x04) & 1U) != 0U) || ((mmioRd(gGpio40Win.va, 0x0C) & 1U) != 0U))) {
        mmioWr(gGpio40Win.va, 0x08, 0U);
        mmioWr(gGpio40Win.va, 0x0C, 0U);
        return kFpErrBusy;
    }

    // Phase 3: Reset counters (only when resetCounters=true so rearm preserves cumulative touch history)
    // and attach shared TLMM Summary SPI 240 handler after status is confirmed clean.
    if (resetCounters) {
        gStorm.reset();
        gIrqSpurious = 0;
        gF175Touch.ring.reset();
    } else {
        gStorm.clearStorm();
    }
    if (!gIrqSharedAttached) {
        if (armcpu_spi_share(kTlmmSummaryIntId, fpGpio40Isr, nullptr) != kIOReturnSuccess) {
            mmioWr(gGpio40Win.va, 0x08, 0U);
            mmioWr(gGpio40Win.va, 0x0C, 0U);
            return kFpErrIo;
        }
        __atomic_store_n(&gIrqSharedAttached, 1U, __ATOMIC_RELEASE);
    }

    // Phase 4: Arm software gates and set INTR_ENABLE = 1 ONLY AFTER INTR_STATUS is confirmed 0.
    __atomic_store_n(&gF175TouchIrqHook, 1U, __ATOMIC_RELEASE);
    __atomic_store_n(&gIrqArmed, 1U, __ATOMIC_RELEASE);
    mmioWr(gGpio40Win.va, 0x08, icfgEn);
    armcpu_spi_mask(kTlmmSummaryIntId, false);
    return 0;
}

static uint32_t fpHalReadGpio40Level(void *) {
    if (!fpEnsureGpioMaps()) return 0U;
    return mmioRd(gGpio40Win.va, 0x04) & 1U;
}

static void fpHalReadButtonsPon(void *, uint32_t *outPwrCnt, uint32_t *outPonIrqCnt) {
    if (outPwrCnt) {
        *outPwrCnt = (&native_buttons_keys) ? native_buttons_keys[0] : 0U;
    }
    if (outPonIrqCnt) {
        *outPonIrqCnt = (&native_buttons_stats) ? static_cast<uint32_t>(native_buttons_stats[4]) : 0U;
    }
}

static void fpHalF175SleepMs(void *, uint32_t ms) {
    if (ms == 0U) return;
    const uint32_t clamped = (ms > 5000U) ? 5000U : ms;
    IOSleep(clamped);
}

static F175HwOps fpMakeF175HwOps() {
    F175HwOps ops;
    ops.ctx             = nullptr;
    ops.readAhbCbcr     = &fpHalReadAhbCbcr;
    ops.voteRailUv      = &fpHalVoteRailUv;
    ops.readBob1Mv      = &fpHalReadBob1Mv;
    ops.setPm8550Gpio9  = &fpHalSetPm8550Gpio9;
    ops.setTlmmGpio42   = &fpHalSetTlmmGpio42;
    ops.prepGpio40Input = &fpHalPrepGpio40Input;
    ops.setGpio40Irq    = &fpHalSetGpio40Irq;
    ops.readGpio40Level = &fpHalReadGpio40Level;
    ops.readButtonsPon  = &fpHalReadButtonsPon;
    ops.sleepMs         = &fpHalF175SleepMs;
    return ops;
}

#if PDX_DEV_DIAG
static __attribute__((noinline)) unsigned fpHandleF175(char *out, unsigned size) {
    if (gF175Touch.armed) {
        (void)gF175Touch.disarm();
    }

    F15DmaBuf &stageSlot = gPreallocSlots[kSlotTaStage];
    if (!stageSlot.prepared || !stageSlot.va || !stageSlot.pa || gTaBytes != kStockEgisapBytes || !gTaShaOk) {
        return static_cast<unsigned>(snprintf(out, size,
            "ERR FP f175: stage stock egisap.mbn (%u B, sha256 verified) via FP_PUT first\n",
            kStockEgisapBytes));
    }
    if (!isStockEgisapImage(stageSlot.va + kTaStagePayloadOff, kStockEgisapBytes)) {
        fpTaFreeLocked();
        return static_cast<unsigned>(snprintf(out, size, "ERR FP f175: sha256 recheck failed, scrubbed\n"));
    }

    uint32_t ufsPre[7] = {}, ufsPost[7] = {};
    if (&native_ufs_rpmb_stats) native_ufs_rpmb_stats(ufsPre);

    uint32_t wcPre = 0U, wcPost = 0U;
    bool wcPreOk = false, wcPostOk = false;
    const int wcPreRc = fpReadSingleWCounter(0x75U, &wcPre, &wcPreOk);

    const uint32_t descsPre = __atomic_load_n(&gLiveDescCount, __ATOMIC_RELAXED);
    const uint64_t stagePaSnap = stageSlot.pa;

    F15DmaBuf localPre[kSlotCount] = {};
    for (uint16_t i = 0; i < kSlotCount; ++i) {
        localPre[i] = gPreallocSlots[i];
        gPreallocSlots[i] = {};
    }
    gTaBytes = 0;
    gTaShaOk = false;

    F175Runner &r = gF175Runner;
    r.resetInPlace(fpMakeF175HwOps(), fpMakeHalOps());

    const uint8_t *stagedPtr = localPre[kSlotTaStage].va + kTaStagePayloadOff;
    const int runRc = r.runFullProbe(
        stagedPtr, kStockEgisapBytes,
        &localPre[kSlotCmd],
        &localPre[kSlotTaStage],
        &localPre[kSlotRpmb],
        &localPre[kSlotFs],
        &localPre[kSlotGpfs],
        &localPre[kSlotTime]);

    // Safety net: free any unconsumed prealloc buffer & guarantee power-down
    for (uint16_t si = 0; si < kSlotCount; ++si) {
        if (localPre[si].prepared) {
            fpHalFreeContig(nullptr, &localPre[si]);
        }
    }
    if (r.pwr.bob1Voted3800 || r.pwr.gpio9High || r.pwr.gpio42High || r.pwr.poweredUp) {
        (void)r.pwr.powerDown();
    }
    if (r.orch.pinnedLeakAlertCnt > 0 || r.orch.ebusyIsolatedCnt > 0) {
        __atomic_fetch_add(&gIsolatedPagesCnt, r.orch.pinnedLeakAlertCnt + r.orch.ebusyIsolatedCnt, __ATOMIC_RELAXED);
    }

    const int wcPostRc = fpReadSingleWCounter(0x76U, &wcPost, &wcPostOk);
    if (&native_ufs_rpmb_stats) native_ufs_rpmb_stats(ufsPost);

    const uint32_t descsPost    = __atomic_load_n(&gLiveDescCount, __ATOMIC_RELAXED);
    const uint32_t ufsDenyDelta = ufsPost[0] - ufsPre[0];
    const uint32_t ufsRdDelta   = ufsPost[2] - ufsPre[2];
    const uint32_t ufsErrDelta  = ufsPost[3] - ufsPre[3];
    const int32_t  wcDelta      = static_cast<int32_t>(wcPost) - static_cast<int32_t>(wcPre);

    const bool bob1PreOk  = f175Bob1PreMvValid(r.pwr.bob1MvPre);
    const bool bob1ActOk  = f175Bob1MvMatches(r.pwr.bob1MvActive, kBob1ActiveMv);
    const bool bob1PostOk = f175Bob1MvMatches(r.pwr.bob1MvPost, kBob1DefaultMv);

    const bool allPass = (
        runRc == 0 &&
        r.pwr.ahbCheckRc == 0 &&
        r.pwr.ahbActiveCheckRc == 0 &&
        r.pwr.powerUpRc == 0 &&
        r.pwr.powerDownRc == 0 &&
        bob1PreOk && bob1ActOk && bob1PostOk &&
        !r.pwr.bob1Voted3800 && !r.pwr.gpio9High && !r.pwr.gpio42High &&
        r.gate1Rc == 0 && r.orch.stageReleasedImmediate && r.orch.stageDelRc == 0 &&
        r.regLstnrRc == 0 &&
        r.gate2Rc == 0 && r.orch.gate2InitHmacRet == 0 &&
        r.spiOpenRc == 0 && r.sensorInitRc == 0 && r.sess40Rc == 0 && r.sess42Rc == 0 && r.tsOpenRc == 0 &&
        r.all5Valid && r.all5Consistent && f175IsValidChipId16(r.finalChipId16) &&
        r.spiCloseRc == 0 && r.teardownRc == 0 &&
        r.orch.totalActiveBridges() == 0U &&
        r.orch.totalActiveMapRefs() == 0U &&
        r.orch.pinnedLeakAlertCnt == 0U &&
        r.orch.ebusyIsolatedCnt == 0U &&
        descsPost == 0U &&
        r.orch.rpmb.denyWriteCnt == 0U &&
        wcPreRc == 0 && wcPostRc == 0 && wcPreOk && wcPostOk &&
        wcPre == wcPost && ufsDenyDelta == 0U);

    const uint32_t dispBob1Pre = (r.pwr.bob1MvPre == 0U && bob1PreOk) ? kBob1DefaultMv : r.pwr.bob1MvPre;

    int n = snprintf(out, size,
        "FP_F175_PRE early_mask=0x%x descs_pre=%u ta_pa=0x%llx wc_pre=%u(rc=%d,ok=%u) ufs_deny_pre=%u\n"
        "FP_F175_PWR ahb_pre_rc=%d ahb_act_rc=%d "
        "m_ahb=0x%08x->0x%08x->0x%08x s_ahb=0x%08x->0x%08x->0x%08x "
        "pu_rc=%d pd_rc=%d bob1_mv=%u(raw=%u)->%u->%u(ok=%u/%u/%u,vrm=0x%x) restore_cnt=%u g9_post=%u g42_post=%u\n"
        "FP_F175_TZ g1_rc=%d stage_del=%lld stage_freed=%u reg_rc=%d g2_rc=%d init_hmac_ret=%d\n"
        "FP_F175_SPI open_rc=%d(nret=%d) init8001_rc=%d(nret=%d) sess40_rc=%d(nret=%d) sess42_rc=%d ts50_rc=%d(nret=%d) "
        "ts5f_rc=%d close_rc=%d(nret=%d) valid5=%u consist5=%u chip_id=0x%04x hwid_pp=0x%02x\n",
        __atomic_load_n(&gEarlyPreallocMask, __ATOMIC_RELAXED), descsPre,
        static_cast<unsigned long long>(stagePaSnap),
        wcPre, wcPreRc, wcPreOk ? 1U : 0U, ufsPre[0],
        r.pwr.ahbCheckRc, r.pwr.ahbActiveCheckRc,
        r.pwr.mAhbCbcr, r.pwr.mAhbCbcrActive, r.pwr.mAhbCbcrPost,
        r.pwr.sAhbCbcr, r.pwr.sAhbCbcrActive, r.pwr.sAhbCbcrPost,
        r.pwr.powerUpRc, r.pwr.powerDownRc,
        dispBob1Pre, r.pwr.bob1MvPre, r.pwr.bob1MvActive, r.pwr.bob1MvPost,
        bob1PreOk ? 1U : 0U, bob1ActOk ? 1U : 0U, bob1PostOk ? 1U : 0U,
        __atomic_load_n(&gFpBob1VrmAddr, __ATOMIC_RELAXED),
        r.pwr.restoreCnt, r.pwr.gpio9High ? 1U : 0U, r.pwr.gpio42High ? 1U : 0U,
        r.gate1Rc, static_cast<long long>(r.orch.stageDelRc), r.orch.stageReleasedImmediate ? 1U : 0U,
        r.regLstnrRc, r.gate2Rc, r.orch.gate2InitHmacRet,
        r.spiOpenRc, r.spiOpenNRet, r.sensorInitRc, r.sensorInitRet,
        r.sess40Rc, r.sess40Ret, r.sess42Rc, r.tsOpenRc, r.tsOpenRet,
        r.tsCloseRc, r.spiCloseRc, r.spiCloseNRet,
        r.all5Valid ? 1U : 0U, r.all5Consistent ? 1U : 0U,
        r.finalChipId16, r.finalHwidPp);

    for (uint32_t i = 0; i < kF175ChipIdIterations && n > 0 && static_cast<unsigned>(n) < size; ++i) {
        const F175ChipReadSample &s = r.samples[i];
        n += snprintf(out + n, size - static_cast<unsigned>(n),
            "FP_F175_READ[%u] rc=%d nret=%d chip_id=0x%04x hwid_pp=0x%02x id_test=%u(0x%02x) reg_test=%u(0x%02x)\n",
            i, s.rc, s.taNRet, s.chipId16, s.hwidPp,
            s.idTestPass ? 1U : 0U, s.idTestByte,
            s.regTestPass ? 1U : 0U, s.regTestByte);
    }

    if (n > 0 && static_cast<unsigned>(n) < size) {
        n += snprintf(out + n, size - static_cast<unsigned>(n),
            "FP_F175_RAII td_rc=%d post_lu_inv=%d br_cr=%u br_del=%u br_act=%u tz_ref_cnt=%u "
            "pinned=%u ebusy_iso=%u descs_post=%u cb_tot=%u pb_rel=%u lstnr_deny_wr=%u\n"
            "FP_F175_RPMB wc_pre=%u wc_post=%u(rc=%d,ok=%u) wc_delta=%d ufs_deny_delta=%u ufs_rd_delta=%u ufs_err_delta=%u\n"
            "FP_F175_GATE=%s\n",
            r.teardownRc, r.orch.gate4PostLookupInv,
            r.orch.createdBridgesCnt, r.orch.deletedBridgesCnt,
            r.orch.totalActiveBridges(), r.orch.totalActiveMapRefs(),
            r.orch.pinnedLeakAlertCnt, r.orch.ebusyIsolatedCnt, descsPost,
            r.orch.totalCallbacks, r.orch.piggybackRelCnt, r.orch.rpmb.denyWriteCnt,
            wcPre, wcPost, wcPostRc, wcPostOk ? 1U : 0U, wcDelta,
            ufsDenyDelta, ufsRdDelta, ufsErrDelta,
            allPass ? "PASS_GO" : "FAIL_STOP");
    }

    return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
}

static __attribute__((noinline)) unsigned fpFormatF175TouchStat(const char *tag, int opRc, char *out, unsigned size) {
    uint32_t liveMvRaw = 0U;
    const int mvRc = fpHalReadBob1Mv(nullptr, &liveMvRaw);
    const uint32_t effMv = (!gF175Touch.armed && mvRc == 0 && liveMvRaw == 0U) ? kBob1DefaultMv : liveMvRaw;
    uint32_t pwrCnt = 0U, ponCnt = 0U;
    fpHalReadButtonsPon(nullptr, &pwrCnt, &ponCnt);
    const uint32_t g40Lvl  = fpHalReadGpio40Level(nullptr);
    const uint32_t g40Cfg  = gGpio40Win.va ? mmioRd(gGpio40Win.va, 0x00) : 0U;
    const uint32_t g40Icfg = gGpio40Win.va ? mmioRd(gGpio40Win.va, 0x08) : 0U;
    const uint32_t pwrDelta = pwrCnt - gF175Touch.ponPwrAtArm;
    const uint32_t ponDelta = ponCnt - gF175Touch.ponIrqAtArm;

    int n = snprintf(out, size,
        "%s rc=%d armed=%u wot_mode=%s wot_calib=%u wot_armed=%u wot_rc=%d "
        "gpio40_lvl=%u irq_armed=%u gpio40_irq_cnt=%u ring_cnt=%u last_irq_ns=%llu "
        "storm_ev=%u masked=%u spur=%u "
        "pon_pwr_cnt=%u(delta=%u) pon_irq_cnt=%u(delta=%u) "
        "bob1_mv=%u(raw=%u,mv_rc=%d) g9=%u g42=%u live_descs=%u "
        "wot_stage=%s wot_script=0x%x wot_step_res=%d wot_nret=%d wot_wait_ms=%u wot_g40_seen=%u "
        "g40_cfg=0x%03x g40_icfg=0x%03x\n",
        tag, opRc, gF175Touch.armed ? 1U : 0U,
        gF175Touch.taWotLoaded ? "tz_wot" : "raw_gpio",
        gF175Touch.wotCalibOk ? 1U : 0U, gF175Touch.wotArmed ? 1U : 0U, gF175Touch.lastWotRc,
        g40Lvl, gIrqArmed, gStorm.totalIrqs,
        gF175Touch.ring.totalRecorded,
        static_cast<unsigned long long>(gF175Touch.ring.lastTsNs),
        gStorm.stormEvents, gStorm.maskedStorm ? 1U : 0U, gIrqSpurious,
        pwrCnt, pwrDelta, ponCnt, ponDelta,
        effMv, liveMvRaw, mvRc,
        gF175Touch.pwr.gpio9High ? 1U : 0U,
        gF175Touch.pwr.gpio42High ? 1U : 0U,
        __atomic_load_n(&gLiveDescCount, __ATOMIC_RELAXED),
        gF175Touch.wotStage ? gF175Touch.wotStage : "none",
        gF175Touch.wotScript,
        gF175Touch.wotStepRes,
        gF175Touch.wotNRet,
        gF175Touch.wotWaitMs,
        gF175Touch.wotG40Seen,
        g40Cfg, g40Icfg);

    const uint32_t recTotal = gF175Touch.ring.totalRecorded;
    const uint32_t showCnt  = (recTotal < 8U) ? recTotal : 8U;
    if (showCnt > 0U && n > 0 && static_cast<unsigned>(n) < size) {
        n += snprintf(out + n, size - static_cast<unsigned>(n), "FP_F175_TOUCH_TS recent=%u:", showCnt);
        const uint32_t wr = gF175Touch.ring.writeIdx;
        for (uint32_t k = showCnt; k > 0U && n > 0 && static_cast<unsigned>(n) < size; --k) {
            const uint32_t idx = (wr + kF175IrqRingCapacity - k) % kF175IrqRingCapacity;
            n += snprintf(out + n, size - static_cast<unsigned>(n), " %llu",
                          static_cast<unsigned long long>(gF175Touch.ring.tsNs[idx]));
        }
        if (n > 0 && static_cast<unsigned>(n) < size) {
            n += snprintf(out + n, size - static_cast<unsigned>(n), "\n");
        }
    }
    return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
}

static __attribute__((noinline)) unsigned fpHandleF175Touch(F175SubCmd sub, char *out, unsigned size) {
    if (sub == F175SubCmd::TouchStat) {
        return fpFormatF175TouchStat("FP_F175_TOUCH_STAT", 0, out, size);
    }
    if (sub == F175SubCmd::TouchRearm) {
        const int rrc = gF175Touch.rearmWot();
        return fpFormatF175TouchStat("FP_F175_TOUCH_REARM", rrc, out, size);
    }
    if (sub == F175SubCmd::TouchDisarm) {
        const int drc = gF175Touch.disarm();
        if (gF175Touch.orch.pinnedLeakAlertCnt > 0 || gF175Touch.orch.ebusyIsolatedCnt > 0) {
            __atomic_fetch_add(&gIsolatedPagesCnt,
                               gF175Touch.orch.pinnedLeakAlertCnt + gF175Touch.orch.ebusyIsolatedCnt,
                               __ATOMIC_RELAXED);
        }
        return fpFormatF175TouchStat("FP_F175_TOUCH_DISARM", drc, out, size);
    }

    // TouchArm or TouchArmRaw
    F15DmaBuf &stageSlot = gPreallocSlots[kSlotTaStage];
    const bool hasStagedTa = (sub == F175SubCmd::TouchArm &&
                              stageSlot.prepared && stageSlot.va && stageSlot.pa &&
                              gTaBytes == kStockEgisapBytes && gTaShaOk);
    int arc = 0;
    if (hasStagedTa) {
        if (!isStockEgisapImage(stageSlot.va + kTaStagePayloadOff, kStockEgisapBytes)) {
            fpTaFreeLocked();
            return static_cast<unsigned>(snprintf(out, size, "ERR FP f175_touch: sha256 recheck failed, scrubbed\n"));
        }
        F15DmaBuf localPre[kSlotCount] = {};
        for (uint16_t i = 0; i < kSlotCount; ++i) {
            localPre[i] = gPreallocSlots[i];
            gPreallocSlots[i] = {};
        }
        gTaBytes = 0;
        gTaShaOk = false;
        const uint8_t *stagedPtr = localPre[kSlotTaStage].va + kTaStagePayloadOff;
        arc = gF175Touch.arm(
            fpMakeF175HwOps(), fpMakeHalOps(),
            /*enableTaWot=*/true, stagedPtr, kStockEgisapBytes,
            &localPre[kSlotCmd], &localPre[kSlotTaStage],
            &localPre[kSlotRpmb], &localPre[kSlotFs],
            &localPre[kSlotGpfs], &localPre[kSlotTime]);
        for (uint16_t si = 0; si < kSlotCount; ++si) {
            if (localPre[si].prepared) {
                fpHalFreeContig(nullptr, &localPre[si]);
            }
        }
    } else {
        arc = gF175Touch.arm(fpMakeF175HwOps(), fpMakeHalOps(), /*enableTaWot=*/false);
    }
    return fpFormatF175TouchStat("FP_F175_TOUCH_ARM", arc, out, size);
}


#endif
static __attribute__((noinline)) unsigned fpFormatF2Stat(const char *tag, int rc, char *out, unsigned size) {
    F2Session *s = gF2;
    uint32_t rst[7] = {}, wst[7] = {};
    if (&native_ufs_rpmb_stats) native_ufs_rpmb_stats(rst);
    if (&native_ufs_rpmb_write_stats) native_ufs_rpmb_write_stats(wst);
    uint32_t liveMvRaw = 0U;
    (void)fpHalReadBob1Mv(nullptr, &liveMvRaw);
    const uint32_t g40Cfg  = (fpEnsureGpioMaps() && gGpio40Win.va) ? (mmioRd(gGpio40Win.va, 0x00) & 0x3FFU) : 0xFFFFU;
    const uint32_t g40Lvl  = (fpEnsureGpioMaps() && gGpio40Win.va) ? (mmioRd(gGpio40Win.va, 0x04) & 1U) : 0U;
    const uint32_t g40Icfg = (fpEnsureGpioMaps() && gGpio40Win.va) ? (mmioRd(gGpio40Win.va, 0x08) & 0x3FFU) : 0xFFFFU;
    const pdxfp::RamVfsStats vs = s ? s->vfs.stats() : pdxfp::RamVfsStats{};
    const uint32_t descs = __atomic_load_n(&gLiveDescCount, __ATOMIC_RELAXED);
    int n = snprintf(out, size,
        "%s rc=%d init=%u stage=%s autoload=%s ta_ret=%d err_irc=%d km_err=%d trig_rc=%d sub=%u dev=%02x:%02x vbt=0x%02x "
        "chal_nz=%u hdl=%u hat=%u enr=%u ver=%u wot=%u wot_wait=%u spi=%u "
        "vfs_f=%u vfs_b=%u/%u vfs_ops=%u/%u "
        "rpmb_gate=%u gk22=%u wr_ops=%u wr_f=%u wr_blk=%u..%u deny_wr=%u "
        "bob1_mv=%u g40_cfg=0x%03x g40_icfg=0x%03x g40_lvl=%u irq_armed=%u irq_cnt=%u storm=%u live_descs=%u\n",
        tag, rc, s ? (s->initialized ? 1U : 0U) : 0U,
        (s && s->lastStage) ? s->lastStage : "none", f1Status(),
        s ? s->lastTaRet : 0, s ? s->orch.lastErrInvokeRc : 0, s ? s->lastKmErr : 0, s ? s->lastTrigRc : 0,
        s ? s->sensorSubtype : 0U, s ? s->devId0 : 0U, s ? s->devId1 : 0U, s ? s->lastVbt : 0U,
        (s && s->preEnrollChallenge != 0ULL) ? 1U : 0U,
        (s && s->hasGkHandle) ? 1U : 0U, (s && s->hasGkHat) ? 1U : 0U,
        (s && s->enrollActive) ? 1U : 0U, (s && s->verifyActive) ? 1U : 0U,
        (s && s->wotStandbyActive) ? 1U : 0U, (s && s->sessionWotWaiting) ? 1U : 0U,
        (s && s->spiOpened) ? 1U : 0U,
        vs.fileCount, vs.usedBytes, vs.quotaBytes, vs.fsOps, vs.gpfsOps,
        wst[0], wst[1], wst[2], wst[3], wst[4], wst[5], rst[0],
        liveMvRaw, g40Cfg, g40Icfg, g40Lvl, gIrqArmed, gStorm.totalIrqs, gStorm.stormEvents, descs);
    return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
}

static __attribute__((noinline)) unsigned fpHandleF2(const F2ParsedCmd &cmd, char *out, unsigned size) {
    F2Session *s = fpEnsureF2Session();
    if (!s) {
        return static_cast<unsigned>(snprintf(out, size, "ERR FP f2: OOM allocating F2Session\n"));
    }

    if (cmd.sub == F2SubCmd::Stat) {
        return fpFormatF2Stat("FP_F2_STAT", s->lastRc, out, size);
    }

    if (cmd.sub == F2SubCmd::VfsStat) {
        const pdxfp::RamVfsStats vs = s->vfs.stats();
        int n = snprintf(out, size,
            "FP_F2_VFS_STAT files=%u open_fds=%u dirs=%u used=%u alloc=%u quota=%u "
            "fs_ops=%u gpfs_ops=%u statfs=%u err_ops=%u unk_fs=%u(0x%x) unk_gpfs=%u(0x%x) "
            "path_rej=%u quota_rej=%u last_errno=%d names=[",
            vs.fileCount, vs.openFdCount, vs.dirCount, vs.usedBytes, vs.allocBytes, vs.quotaBytes,
            vs.fsOps, vs.gpfsOps, vs.statFsOps, vs.errOps,
            vs.unkFsCmdCnt, vs.lastUnkFsCmd, vs.unkGpfsCmdCnt, vs.lastUnkGpfsCmd,
            vs.pathRejectCnt, vs.quotaRejectCnt, vs.lastErrno);
        bool first = true;
        for (size_t i = 0; i < pdxfp::PdxFpRamVfs::kMaxFiles && n > 0 && static_cast<unsigned>(n) < size; ++i) {
            const auto &f = s->vfs.files[i];
            if (!f.used || f.unlinked) continue;
            n += snprintf(out + n, size - static_cast<unsigned>(n), "%s%s:%u",
                          first ? "" : ",", f.path, static_cast<unsigned>(f.size));
            first = false;
        }
        if (n > 0 && static_cast<unsigned>(n) < size) {
            n += snprintf(out + n, size - static_cast<unsigned>(n), "]\n");
        }
        return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
    }

    if ((cmd.sub==F2SubCmd::VfsClear || cmd.sub==F2SubCmd::DisarmClear) &&
        pdx_f3_available()) return fpFormatF2Stat("FP_F3_USE_DELETE",kFpErrPerm,out,size);
    if (cmd.sub == F2SubCmd::VfsClear) {
        s->vfs.init(fpMakeVfsOps());
        return fpFormatF2Stat("FP_F2_VFS_CLEAR", 0, out, size);
    }

    if (cmd.sub == F2SubCmd::Disarm || cmd.sub == F2SubCmd::DisarmClear) {
        const int drc = s->disarm(cmd.sub == F2SubCmd::DisarmClear);
        if (s->orch.pinnedLeakAlertCnt > 0 || s->orch.ebusyIsolatedCnt > 0) {
            __atomic_fetch_add(&gIsolatedPagesCnt,
                               s->orch.pinnedLeakAlertCnt + s->orch.ebusyIsolatedCnt,
                               __ATOMIC_RELAXED);
        }
        return fpFormatF2Stat("FP_F2_DISARM", drc, out, size);
    }

    if (cmd.sub == F2SubCmd::Init) {
#if PDX_DEV_DIAG
        if (gF175Touch.armed) {
            (void)gF175Touch.disarm();
        }
#endif
        F15DmaBuf &stageSlot = gPreallocSlots[kSlotTaStage];
        if (!stageSlot.prepared || !stageSlot.va || !stageSlot.pa || gTaBytes != kStockEgisapBytes || !gTaShaOk) {
            return static_cast<unsigned>(snprintf(out, size,
                "ERR FP f2 init: stage stock egisap.mbn (%u B) via FP_PUT first\n", kStockEgisapBytes));
        }
        if (!isStockEgisapImage(stageSlot.va + kTaStagePayloadOff, kStockEgisapBytes)) {
            fpTaFreeLocked();
            return static_cast<unsigned>(snprintf(out, size, "ERR FP f2 init: sha256 recheck failed, scrubbed\n"));
        }
        F15DmaBuf localPre[kSlotCount] = {};
        for (uint16_t i = 0; i < kSlotCount; ++i) {
            localPre[i] = gPreallocSlots[i];
            gPreallocSlots[i] = {};
        }
        gTaBytes = 0;
        gTaShaOk = false;
        const uint8_t *stagedPtr = localPre[kSlotTaStage].va + kTaStagePayloadOff;
        const int restore=fpCheckpoint(s,false);
        const int irc = restore ? restore : s->initSession(
            fpMakeF175HwOps(), fpMakeF2HalOps(), fpMakeVfsOps(),
            stagedPtr, kStockEgisapBytes,
            &localPre[kSlotCmd], &localPre[kSlotTaStage],
            &localPre[kSlotRpmb], &localPre[kSlotFs],
            &localPre[kSlotGpfs], &localPre[kSlotTime],
            /*resetVfs=*/false);
        for (uint16_t si = 0; si < kSlotCount; ++si) {
            if (localPre[si].prepared) {
                fpHalFreeContig(nullptr, &localPre[si]);
            }
        }
        if (irc == 0) {
            /* Defer OSMetaClass/IOService registration until AFTER gFpLock is released! */
            __atomic_store_n(&gFpBridgePublishPending, 1U, __ATOMIC_RELEASE);
        }
        return fpFormatF2Stat("FP_F2_INIT", irc, out, size);
    }

    if (cmd.sub == F2SubCmd::PreEnroll) {
        const int rc = s->refreshPreEnrollAndVbt();
        int n = snprintf(out, size,
            "FP_F2_PRE_ENROLL rc=%d chal_nz=%u auth_id_nz=%u vbt=0x%02x vbt_ok=%u\n",
            rc, (s->preEnrollChallenge != 0ULL) ? 1U : 0U,
            (s->authId != 0ULL) ? 1U : 0U, s->lastVbt, f2IsVbtOk(s->lastVbt) ? 1U : 0U);
        return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
    }

    if (cmd.sub == F2SubCmd::GkEnroll || cmd.sub == F2SubCmd::GkVerify) {
        uint32_t wcPre = 0, wcPost = 0;
        bool wcPreOk = false, wcPostOk = false;
        (void)fpReadSingleWCounter(0xF1U, &wcPre, &wcPreOk);
        const int rc = (cmd.sub == F2SubCmd::GkEnroll) ? s->gkEnroll() : s->gkVerify();
        (void)fpReadSingleWCounter(0xF2U, &wcPost, &wcPostOk);
        uint32_t wst[7] = {};
        if (&native_ufs_rpmb_write_stats) native_ufs_rpmb_write_stats(wst);
        const int32_t wcDelta = static_cast<int32_t>(wcPost) - static_cast<int32_t>(wcPre);
        int n = snprintf(out, size,
            "%s rc=%d km_err=%d handle_ok=%u hat_len=%u wc_pre=%u wc_post=%u wc_delta=%d "
            "gate=%u gk22=%u gk22_diag=0x%08x wr_ops=%u wr_f=%u blk_min=%u blk_max=%u lstnr_blk=%u..%u lstnr_deny=%u "
            "deny_code=%u rd_sp=%u cb_inv=[%u,%u,%u,%u]\n",
            (cmd.sub == F2SubCmd::GkEnroll) ? "FP_F2_GK_ENROLL" : "FP_F2_GK_VERIFY",
            rc, s->lastKmErr, s->hasGkHandle ? 1U : 0U, s->hasGkHat ? static_cast<unsigned>(kGkHatBytes) : 0U,
            wcPre, wcPost, wcDelta,
            wst[0], wst[1], wst[6], wst[2], wst[3], wst[4], wst[5],
            s->orch.rpmb.writeMinBlock, s->orch.rpmb.writeMaxBlock, s->orch.rpmb.denyWriteCnt,
            s->orch.rpmb.lastDenyCode, s->orch.rpmb.spanCount,
            s->orch.slots[kSlotRpmb].cbInvokes, s->orch.slots[kSlotFs].cbInvokes,
            s->orch.slots[kSlotGpfs].cbInvokes, s->orch.slots[kSlotTime].cbInvokes);
        return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
    }

    if (cmd.sub == F2SubCmd::EnrollStart) {
        const int rc = s->enrollStart();
        return fpFormatF2Stat("FP_F2_ENROLL_START", rc, out, size);
    }

    if (cmd.sub == F2SubCmd::EnrollStepArm ||
        cmd.sub == F2SubCmd::EnrollStepCap || cmd.sub == F2SubCmd::EnrollStepProc ||
        cmd.sub == F2SubCmd::EnrollStepOff || cmd.sub == F2SubCmd::EnrollStepCommit ||
        cmd.sub == F2SubCmd::EnrollStepAuto) {
        int rc = s->enrollStep(cmd.sub);
        if (!rc && s->lastEnroll.committed) rc=fpCheckpoint(s,true);
        const F2EnrollStepResult &e = s->lastEnroll;
        const uint32_t g40Cfg  = (fpEnsureGpioMaps() && gGpio40Win.va) ? (mmioRd(gGpio40Win.va, 0x00) & 0x3FFU) : 0xFFFFU;
        const uint32_t g40Lvl  = (fpEnsureGpioMaps() && gGpio40Win.va) ? (mmioRd(gGpio40Win.va, 0x04) & 1U) : 0U;
        const uint32_t g40Icfg = (fpEnsureGpioMaps() && gGpio40Win.va) ? (mmioRd(gGpio40Win.va, 0x08) & 0x3FFU) : 0xFFFFU;
        const pdxfp::RamVfsStats vs = s->vfs.stats();
        int n = snprintf(out, size,
            "FP_F2_ENROLL_STEP rc=%d ta_ret=%d has_ret=%u err=%d commit_err=%d img=%u ftc=%u ftx=%u pct=%u committed=%u fid=%u "
            "wot_armed=%u spi=%u g40_cfg=0x%03x g40_icfg=0x%03x g40_lvl=%u irq_armed=%u irq_cnt=%u storm=%u "
            "vfs_f=%u vfs_b=%u vfs_err=%u unk_fs=%u\n",
            rc, s->lastTaRet, e.hasRet ? 1U : 0U, e.errCode, e.commitErr, e.imgStatus, e.ftc, e.ftx, e.pct,
            e.committed ? 1U : 0U, e.fid,
            e.wotArmed ? 1U : 0U, s->spiOpened ? 1U : 0U,
            g40Cfg, g40Icfg, g40Lvl, gIrqArmed, gStorm.totalIrqs, gStorm.stormEvents,
            vs.fileCount, vs.usedBytes, vs.errOps, vs.unkFsCmdCnt);
        return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
    }

    if (cmd.sub == F2SubCmd::EnrollEnd) {
        const int rc = s->enrollEnd();
        return fpFormatF2Stat("FP_F2_ENROLL_END", rc, out, size);
    }

    if (cmd.sub == F2SubCmd::VerifyStart) {
        const int rc = s->verifyStart();
        return fpFormatF2Stat("FP_F2_VERIFY_START", rc, out, size);
    }

    if (cmd.sub == F2SubCmd::VerifyStepArm ||
        cmd.sub == F2SubCmd::VerifyStepCap || cmd.sub == F2SubCmd::VerifyStepMatch ||
        cmd.sub == F2SubCmd::VerifyStepOff || cmd.sub == F2SubCmd::VerifyStepAuto) {
        const int rc = s->verifyStep(cmd.sub);
        const F2VerifyStepResult &v = s->lastVerify;
        const uint32_t g40Cfg  = (fpEnsureGpioMaps() && gGpio40Win.va) ? (mmioRd(gGpio40Win.va, 0x00) & 0x3FFU) : 0xFFFFU;
        const uint32_t g40Lvl  = (fpEnsureGpioMaps() && gGpio40Win.va) ? (mmioRd(gGpio40Win.va, 0x04) & 1U) : 0U;
        const uint32_t g40Icfg = (fpEnsureGpioMaps() && gGpio40Win.va) ? (mmioRd(gGpio40Win.va, 0x08) & 0x3FFU) : 0xFFFFU;
        int n = snprintf(out, size,
            "FP_F2_VERIFY_STEP rc=%d ta_ret=%d has_rvt=%u err=%d img=%u ftc=%u ftm=%u ftu=%u "
            "cap_img=%u cap_ftc=%u cap_err=%d match_err=%d "
            "match=%u slot=%u fid=%u hat_ok=%u hat_len=%u "
            "wot_armed=%u spi=%u g40_cfg=0x%03x g40_icfg=0x%03x g40_lvl=%u irq_armed=%u irq_cnt=%u storm=%u\n",
            rc, s->lastTaRet, v.hasRvt ? 1U : 0U, v.errCode, v.imgStatus, v.ftc, v.ftm, v.ftu,
            v.capImg, v.capFtc, v.capErr, v.matchErr,
            v.matched ? 1U : 0U, v.matchedSlot, v.matchedFid,
            (v.matched && v.hasHat && v.hatNonZero) ? 1U : 0U, v.matched ? v.hatLen : 0U,
            v.wotArmed ? 1U : 0U, s->spiOpened ? 1U : 0U,
            g40Cfg, g40Icfg, g40Lvl, gIrqArmed, gStorm.totalIrqs, gStorm.stormEvents);
        return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
    }

    if (cmd.sub == F2SubCmd::VerifyEnd) {
        const int rc = s->verifyEnd();
        return fpFormatF2Stat("FP_F2_VERIFY_END", rc, out, size);
    }

    if (cmd.sub == F2SubCmd::List) {
        const int rc = s->listTemplates();
        int n = snprintf(out, size, "FP_F2_LIST rc=%d count=%u valid=%d fids=[",
                         rc, s->regTable.count, s->regTable.validFlag);
        bool first = true;
        for (size_t i = 0; i < kMaxTemplates && n > 0 && static_cast<unsigned>(n) < size; ++i) {
            if (s->regTable.fids[i] != 0U) {
                n += snprintf(out + n, size - static_cast<unsigned>(n), "%s%u",
                              first ? "" : ",", s->regTable.fids[i]);
                first = false;
            }
        }
        if (n > 0 && static_cast<unsigned>(n) < size) {
            n += snprintf(out + n, size - static_cast<unsigned>(n), "] vfs_f=%u\n", s->vfs.stats().fileCount);
        }
        return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
    }

    if (cmd.sub == F2SubCmd::DelOne || cmd.sub == F2SubCmd::DelAll) {
        uint32_t deleted = 0;
        int rc = s->deleteTemplates(cmd.argU32, cmd.sub == F2SubCmd::DelAll, &deleted);
        if (!rc && deleted)rc=fpCheckpoint(s,true);
        int n = snprintf(out, size, "FP_F2_DEL rc=%d ta_ret=%d stage=%s vfs_err=%d deleted=%u remain=%u vfs_f=%u\n",
                         rc, s->lastTaRet, s->lastStage ? s->lastStage : "?", s->lastVfsErr,
                         deleted, s->regTable.count, s->vfs.stats().fileCount);
        return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
    }

    if (cmd.sub == F2SubCmd::WotArm) {
        const int rc = s->wotArm();
        return fpFormatF2Stat("FP_F2_WOT_ARM", rc, out, size);
    }

    if (cmd.sub == F2SubCmd::WotStat) {
        // STRICTLY ZERO-SPI / ZERO-SMC read-only status for WOT interrupt polling!
        const uint32_t g40Cfg  = (fpEnsureGpioMaps() && gGpio40Win.va) ? (mmioRd(gGpio40Win.va, 0x00) & 0x3FFU) : 0xFFFFU;
        const uint32_t g40Lvl  = (fpEnsureGpioMaps() && gGpio40Win.va) ? (mmioRd(gGpio40Win.va, 0x04) & 1U) : 0U;
        const uint32_t g40Icfg = (fpEnsureGpioMaps() && gGpio40Win.va) ? (mmioRd(gGpio40Win.va, 0x08) & 0x3FFU) : 0xFFFFU;
        int n = snprintf(out, size,
            "FP_F2_WOT_STAT wot=%u wot_wait=%u spi=%u irq_armed=%u irq_cnt=%u rec=%u "
            "g40_cfg=0x%03x g40_icfg=0x%03x g40_lvl=%u storm=%u masked=%u\n",
            s->wotStandbyActive ? 1U : 0U, s->sessionWotWaiting ? 1U : 0U, s->spiOpened ? 1U : 0U,
            gIrqArmed, gStorm.totalIrqs, gF175Touch.ring.totalRecorded,
            g40Cfg, g40Icfg, g40Lvl, gStorm.stormEvents, gStorm.maskedStorm ? 1U : 0U);
        return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
    }

    return static_cast<unsigned>(snprintf(out, size, "ERR FP f2 unknown subcmd\n"));
}

} // anonymous namespace

#if F1_ENABLED
#include "F1Worker.inc"
// NM-DAILY48 "FP f1 [stat|save|hide|show|mode 600|mode 400]", gFpLock held.
extern "C" int pdx_f1_write(unsigned,const uint8_t *,unsigned);
extern "C" int pdx_f1_switch(int);
extern "C" unsigned pdx_f1_stat(char *,unsigned);
static __attribute__((noinline)) int f1SaveLocked(int *ta) {
    F15DmaBuf &slot=gPreallocSlots[kSlotTaStage];
    uint8_t meta[F1MetaBytes]={};
    *ta=-1;
    if(!gTaShaOk || gTaBytes!=kStockEgisapBytes || !slot.prepared || !slot.va || !gF2 ||
       gF2->getGkHandle(meta+F1HandleOff,F1HandleBytes)) return -1;
    memcpy(meta,"PDX1TA01",8);
    memcpy(meta+8,kStockEgisapSha256,32);
    sha256Compute(meta,98,meta+98);
    int rc=f1load::validate(meta,slot.va+kTaStagePayloadOff,kStockEgisapSha256);
    *ta=rc==F1Ok?pdx_f1_write(1,slot.va+kTaStagePayloadOff,kStockEgisapBytes):900+rc;
    rc=*ta?-1:pdx_f1_write(0,meta,sizeof(meta));
    f15SecureZero(meta,sizeof(meta));
    return rc;
}
// Reads both files back through the boot-time reader and its policy.
static __attribute__((noinline)) int f1Check() {
    F1KernelIO io;
    uint8_t meta[F1MetaBytes]={};
    uint8_t *ta=io.alloc(kStockEgisapBytes);
    int rc=ta?io.read(0,meta,sizeof(meta)):F1Error;
    if(rc==F1Ok) rc=io.read(1,ta,kStockEgisapBytes);
    if(rc==F1Ok) rc=f1load::validate(meta,ta,kStockEgisapSha256);
    if(ta) io.release(ta,kStockEgisapBytes);
    f15SecureZero(meta,sizeof(meta));
    return rc;
}
static __attribute__((noinline)) unsigned f1Control(const char *q,char *out,unsigned size) {
    int ta=0,rc=0;
    while(*q==' ') ++q;
    if(!strcmp(q,"save")) rc=f1SaveLocked(&ta);
    else if(!strcmp(q,"hide")) rc=pdx_f1_switch(0);
    else if(!strcmp(q,"show")) rc=pdx_f1_switch(1);
    else if(!strcmp(q,"mode 600")) rc=pdx_f1_switch(0600);
    else if(!strcmp(q,"mode 400")) rc=pdx_f1_switch(0400);
    else if(*q && strcmp(q,"stat")) return static_cast<unsigned>(snprintf(out,size,"ERR FP f1\n"));
    int n=snprintf(out,size,"%s FP_F1 rc=%d ta=%d autoload=%s check=%d\n",rc?"ERR":"OK",rc,ta,f1Status(),f1Check());
    return static_cast<unsigned>(n)+pdx_f1_stat(out+n,size-static_cast<unsigned>(n));
}
#endif
// ============================================================================
// Early-Boot Pure-RAM Contiguous Allocation Hook (0 SMC, 0 UFS, 0 MMIO!)
// ============================================================================
extern "C" void pdx_fp_f15_early_alloc(void) {
    if (__atomic_exchange_n(&gEarlyPreallocDone, 1U, __ATOMIC_ACQ_REL)) return;
    if (!fpEnsureLock()) return;
    IOLockLock(gFpLock);
    static const size_t kSlotBytes[kSlotCount] = {
        kCmdAllocBytes,        // 32 KiB
        kTaStageAllocBytes,    // 4 MiB
        kLstnrAllocBytesRpmb,  // 28 KiB (0x6400 B rounded to page)
        kLstnrAllocBytesFs,    // 20 KiB (0x5000 B)
        kLstnrAllocBytesGpfs,  // 504 KiB (0x7e000 B)
        kLstnrAllocBytesTime   // 20 KiB (0x5000 B)
    };
    uint32_t mask = 0;
    for (uint16_t i = 0; i < kSlotCount; ++i) {
        if (!gPreallocSlots[i].prepared) {
            if (fpHalAllocContig(nullptr, kSlotBytes[i], &gPreallocSlots[i]) == 0) {
                mask |= (1U << i);
            }
        } else {
            mask |= (1U << i);
        }
    }
    __atomic_store_n(&gEarlyPreallocMask, mask, __ATOMIC_RELEASE);
    IOLockUnlock(gFpLock);
#if F1_ENABLED
    f1Schedule();
#endif
    // Early boot: uptime is small, so 305 s from here is past the provisioning floor.
    if (pdx_f3_available() && (gF3Call=thread_call_allocate(fpProvision,nullptr))) fpArmProvision(305);
}

// ============================================================================
// 27027 On-Demand Entry Point (zero boot-time TZ/UFS/GPIO activity!)
// ============================================================================
// Fixed-size, non-destructive stream. Writers never wait for a reader or allocate.
// Numeric diagnostics only. No identity, sensor image, template or HAT bytes.
struct FpTrace6 {
    uint64_t us;
    uint32_t seq, kind, a,b,c,d,e,f,g,h;
};
static FpTrace6 tr6[512];
static uint32_t tr6Seq, tr6Busy, tr6Drop;
extern "C" void pdx_trace6(uint32_t kind, uint32_t a, uint32_t b, uint32_t c, uint32_t d,
                          uint32_t e, uint32_t f, uint32_t g, uint32_t h) {
    if (__atomic_exchange_n(&tr6Busy,1U,__ATOMIC_ACQUIRE)) {
        __atomic_fetch_add(&tr6Drop,1U,__ATOMIC_RELAXED);
        return;
    }
    const uint32_t seq=++tr6Seq;
    tr6[seq & 511U]={nowNs()/1000ULL,seq,kind,a,b,c,d,e,f,g,h};
    __atomic_store_n(&tr6Busy,0U,__ATOMIC_RELEASE);
}
static unsigned readTrace6(const char *q,char *out,unsigned size) {
    uint32_t after=0;
    while (*q==' ') ++q;
    while (*q>='0' && *q<='9') {
        const uint32_t v=static_cast<uint32_t>(*q++-'0');
        if (after>(0xffffffffU-v)/10U) return 0;
        after=after*10U+v;
    }
    if (*q || size<200U) return 0;
    if (__atomic_exchange_n(&tr6Busy,1U,__ATOMIC_ACQUIRE))
        return snprintf(out,size,"BUSY6\n");
    const uint32_t top=tr6Seq;
    __atomic_store_n(&tr6Busy,0U,__ATOMIC_RELEASE);
    unsigned n=snprintf(out,size,"T6 %u %u\n",top,__atomic_load_n(&tr6Drop,__ATOMIC_RELAXED));
    if (top>512U && after<top-512U) after=top-512U;
    while (after<top && size-n>160U) {
        if (__atomic_exchange_n(&tr6Busy,1U,__ATOMIC_ACQUIRE)) break;
        const FpTrace6 r=tr6[(++after)&511U];
        __atomic_store_n(&tr6Busy,0U,__ATOMIC_RELEASE);
        if (r.seq!=after) break;
        n+=snprintf(out+n,size-n,"%u %llu %u %u %u %u %u %u %u %u %u\n",
                    r.seq,(unsigned long long)r.us,r.kind,r.a,r.b,r.c,r.d,r.e,r.f,r.g,r.h);
    }
    return n;
}

extern "C" unsigned pdx_fp_ctl(const char *args, char *out, unsigned size) {
    if (!out || size == 0) return 0;
    const char *traceCmd=args ? args : "";
    while (*traceCmd==' ') ++traceCmd;
    if (!strncmp(traceCmd,"trace6",6) && (traceCmd[6]==0 || traceCmd[6]==' '))
        return readTrace6(traceCmd+6,out,size);
    if (!fpEnsureLock()) {
        return static_cast<unsigned>(snprintf(out, size, "ERR FP lock alloc failed\n"));
    }
    IOLockLock(gFpLock);
#if F1_ENABLED
    if(f1Publishing) { IOLockUnlock(gFpLock); return static_cast<unsigned>(snprintf(out,size,"ERR FP busy\n")); }
#endif
    unsigned ret = 0;
#if F1_ENABLED
    if(!strncmp(traceCmd,"f1",2) && (traceCmd[2]==0 || traceCmd[2]==' ')) {
        ret=f1Control(traceCmd+2,out,size);
        IOLockUnlock(gFpLock);
        return ret;
    }
#endif

    const F2ParsedCmd f2Cmd = f2ParseCmd(args);
    if (f2Cmd.sub != F2SubCmd::NotF2) {
        ret = fpHandleF2(f2Cmd, out, size);
        IOLockUnlock(gFpLock);
        if (__atomic_load_n(&gFpBridgePublishPending, __ATOMIC_ACQUIRE) != 0U) {
            extern int pdx_fp_bridge_publish_service(void);
            if (pdx_fp_bridge_publish_service() == 0) {
                __atomic_store_n(&gFpBridgePublishPending, 0U, __ATOMIC_RELEASE);
            }
        }
        return ret;
    }

#if PDX_DEV_DIAG
    const F175SubCmd f175Sub = f175ParseCmd(args);
    if (f175Sub == F175SubCmd::RunF175) {
        ret = fpHandleF175(out, size);
        IOLockUnlock(gFpLock);
        return ret;
    }
    if (f175Sub != F175SubCmd::DelegateF15) {
        ret = fpHandleF175Touch(f175Sub, out, size);
        IOLockUnlock(gFpLock);
        return ret;
    }

#endif
    const F15SubCmd f15Sub = f15ParseCmd(args);
#if PDX_DEV_DIAG
    if (f15Sub == F15SubCmd::RunF15b) {
        ret = fpHandleF15b(out, size);
        IOLockUnlock(gFpLock);
        return ret;
    }
#endif
    if (f15Sub == F15SubCmd::F15Status) {
        uint32_t rst[7] = {};
        if (&native_ufs_rpmb_stats) native_ufs_rpmb_stats(rst);
        int n = snprintf(out, size,
            "FP_F15_STATUS early_mask=0x%x live_descs=%u isolated_pages=%u ta_staged=%u "
            "rpmb_deny_wr=%u rpmb_q=%u rpmb_rd=%u rpmb_err=%u\n",
            __atomic_load_n(&gEarlyPreallocMask, __ATOMIC_RELAXED),
            __atomic_load_n(&gLiveDescCount, __ATOMIC_RELAXED),
            __atomic_load_n(&gIsolatedPagesCnt, __ATOMIC_RELAXED),
            (gPreallocSlots[kSlotTaStage].prepared && gTaShaOk) ? 1U : 0U,
            rst[0], rst[1], rst[2], rst[3]);
        ret = n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
        IOLockUnlock(gFpLock);
        return ret;
    }

    const FpSubCmd sub = fpParseCmd(args);
    switch (sub) {
    case FpSubCmd::Status: {
        uint32_t rst[7] = {};
        if (&native_ufs_rpmb_stats) native_ufs_rpmb_stats(rst);
        int n = snprintf(out, size,
            "FP_F1 ready=1 boot_auto=0 gpio_mapped=%u irq_armed=%u irq_cnt=%u masked_storm=%u "
            "rpmb_hook=%u deny_wr=%u rpmb_q=%u rpmb_rd=%u early_mask=0x%x live_descs=%u iso=%u f175_armed=%u "
            "cmds=[status|f2 [...]|f175|f175_touch [arm [raw]|rearm|stat|disarm]|f15 [status]|gpio ...|rpmb [denytest]|smc|km [64|32|legacy|ta]|ta_free]\n",
            (gGpio40Win.va && gGpio42Win.va) ? 1U : 0U,
            gIrqArmed, gStorm.totalIrqs, gStorm.maskedStorm ? 1U : 0U,
            (&native_ufs_rpmb_cmd_ro) ? 1U : 0U, rst[0], rst[1], rst[2],
            __atomic_load_n(&gEarlyPreallocMask, __ATOMIC_RELAXED),
            __atomic_load_n(&gLiveDescCount, __ATOMIC_RELAXED),
            __atomic_load_n(&gIsolatedPagesCnt, __ATOMIC_RELAXED),
#if PDX_DEV_DIAG
            gF175Touch.armed ? 1U : 0U);
#else
            0U);
#endif
        ret = n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
        break;
    }
    case FpSubCmd::GpioStatus:
    case FpSubCmd::GpioIrqOn:
    case FpSubCmd::GpioIrqOff:
    case FpSubCmd::GpioIrqClear:
    case FpSubCmd::GpioResetLow:
    case FpSubCmd::GpioResetHigh:
    case FpSubCmd::GpioResetPulse:
    case FpSubCmd::GpioVccStatus:
    case FpSubCmd::GpioVccOn:
    case FpSubCmd::GpioVccOff:
        ret = fpHandleGpio(sub, out, size);
        break;
#if PDX_DEV_DIAG
    case FpSubCmd::RpmbProbe:
        ret = fpHandleRpmb(false, out, size);
        break;
    case FpSubCmd::RpmbDenyTest:
        ret = fpHandleRpmb(true, out, size);
        break;
    case FpSubCmd::SmcProbe:
        ret = fpHandleSmcProbe(out, size);
        break;
    case FpSubCmd::KmProbe:
        ret = fpHandleKmProbe(-1, false, out, size);
        break;
    case FpSubCmd::KmProbe64:
        ret = fpHandleKmProbe(1, false, out, size);
        break;
    case FpSubCmd::KmProbe32:
        ret = fpHandleKmProbe(0, false, out, size);
        break;
    case FpSubCmd::KmProbeLegacy:
        ret = fpHandleKmProbe(-1, true, out, size);
        break;
    case FpSubCmd::KmProbeWithTa:
        ret = fpHandleKmWithTa(out, size);
        break;
#endif
    case FpSubCmd::TaFree:
        fpTaFreeLocked();
        ret = static_cast<unsigned>(snprintf(out, size, "FP_TA_FREE ok=1 live_descs=%u\n",
                                             __atomic_load_n(&gLiveDescCount, __ATOMIC_RELAXED)));
        break;
    case FpSubCmd::Unknown:
    default:
        ret = static_cast<unsigned>(snprintf(out, size,
            "ERR FP unknown subcmd (use: FP status | FP f175 | FP f175_touch [arm [raw]|rearm|stat|disarm] | FP f15 [status] | FP gpio ... | FP rpmb [denytest] | FP smc | FP km [64|32|legacy|ta] | FP ta_free)\n"));
        break;
    }
    IOLockUnlock(gFpLock);
    return ret;
}

extern "C" int pdx_fp_ta_prepare(unsigned len) {
    if (len != kStockEgisapBytes) return kFpErrInval;
    if (!fpEnsureLock()) return kFpErrNoMem;
    IOLockLock(gFpLock);
#if F1_ENABLED
    if(f1Publishing) { IOLockUnlock(gFpLock); return kFpErrBusy; }
    f1Gate.manual=true;
#endif
    gTaBytes = 0;
    gTaShaOk = false;

    F15DmaBuf &stage = gPreallocSlots[kSlotTaStage];
    if (!stage.prepared) {
        const int arc = fpHalAllocContig(nullptr, kTaStageAllocBytes, &stage);
        if (arc != 0) {
            IOLockUnlock(gFpLock);
            return arc;
        }
    }
    memset(stage.va, 0, stage.allocBytes);
    cacheCleanInvToPoc(stage.va, stage.allocBytes);
    IOLockUnlock(gFpLock);
    return 0;
}

extern "C" int pdx_fp_ta_write(unsigned off, const void *src, unsigned n) {
    if (!src || n == 0 || off > kStockEgisapBytes || n > kStockEgisapBytes - off) return kFpErrInval;
    if (!gFpLock) return kFpErrNoDev;
    IOLockLock(gFpLock);
#if F1_ENABLED
    if(f1Publishing) { IOLockUnlock(gFpLock); return kFpErrBusy; }
    f1Gate.manual=true;
#endif
    F15DmaBuf &stage = gPreallocSlots[kSlotTaStage];
    if (!stage.prepared || !stage.va) {
        IOLockUnlock(gFpLock);
        return kFpErrNoDev;
    }
    memcpy(stage.va + kTaStagePayloadOff + off, src, n);
    IOLockUnlock(gFpLock);
    return 0;
}

extern "C" unsigned pdx_fp_ta_finish(unsigned got, char *out, unsigned size) {
    if (!out || size == 0) return 0;
    if (!fpEnsureLock()) return static_cast<unsigned>(snprintf(out, size, "ERR FP_PUT lock\n"));
    IOLockLock(gFpLock);
#if F1_ENABLED
    if(f1Publishing) { IOLockUnlock(gFpLock); return static_cast<unsigned>(snprintf(out,size,"ERR FP busy\n")); }
    f1Gate.manual=true;
#endif
    F15DmaBuf &stage = gPreallocSlots[kSlotTaStage];
    if (!stage.prepared || !stage.va || got != kStockEgisapBytes) {
        fpTaFreeLocked();
        IOLockUnlock(gFpLock);
        int n = snprintf(out, size, "ERR FP_PUT size_mismatch got=%u want=%u\n", got, kStockEgisapBytes);
        return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
    }
    cacheCleanInvToPoc(stage.va, stage.allocBytes);
    if (!isStockEgisapImage(stage.va + kTaStagePayloadOff, kStockEgisapBytes)) {
        fpTaFreeLocked();
        IOLockUnlock(gFpLock);
        int n = snprintf(out, size, "ERR FP_PUT sha256_mismatch scrubbed=1\n");
        return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
    }
    gTaBytes = got;
    gTaShaOk = true;
    const uint64_t pa = stage.pa;
    IOLockUnlock(gFpLock);
    int n = snprintf(out, size, "OK FP_PUT bytes=%u sha256=stock_verified pa=0x%llx\n",
                     got, static_cast<unsigned long long>(pa));
    return n < 0 ? 0 : (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1);
}

extern "C" int pdx_fp_gk_handle_put(const uint8_t *src, unsigned len) {
    if (!src || len != kGkHandleBytes) return kFpErrInval;
    if (!fpEnsureLock()) return kFpErrNoMem;
    IOLockLock(gFpLock);
#if F1_ENABLED
    if(f1Publishing) { IOLockUnlock(gFpLock); return kFpErrBusy; }
    f1Gate.manual=true;
#endif
    F2Session *s = fpEnsureF2Session();
    const int rc = s ? s->setGkHandle(src, len) : kFpErrNoMem;
    IOLockUnlock(gFpLock);
    return rc;
}

extern "C" int pdx_fp_gk_handle_get(uint8_t *dst, unsigned cap) {
    if (!dst || cap < kGkHandleBytes) return kFpErrInval;
    if (!fpEnsureLock()) return kFpErrNoMem;
    IOLockLock(gFpLock);
    F2Session *s = gF2;
    const int rc = s ? s->getGkHandle(dst, cap) : kFpErrNoDev;
    IOLockUnlock(gFpLock);
    return rc;
}

// ============================================================================
// NM-FP-F3a Kernel Bridge Backend (ABI v2, shared gFpLock + gF2, zero raw export)
// ============================================================================
static volatile uint32_t gFpMetaLoaded       = 0U; // 0=unloaded, 1=loading, 2=loaded, 3=failed (terminal)
static volatile uint32_t gFpBridgePublished  = 0U; // 0=unpublished, 1=publishing, 2=published
static pdx_fp_bridge::FpEnrollProgressTracker gFpEnrollProgress;
static uint32_t gFpPreEnrollFids[PDX_FP_MAX_TEMPLATES] = {};

static inline uint32_t fpReadGpio40LvlSafe() {
    return (fpEnsureGpioMaps() && gGpio40Win.va) ? (mmioRd(gGpio40Win.va, 0x04) & 1U) : 0U;
}

// P1-08 + P1-16: Retryable service publisher; tracks OSMetaClass load separately from
// IOService publish so transient provider/worker errors never brick service availability.
extern "C" int pdx_fp_bridge_publish_service(void) {
    if (__atomic_load_n(&gFpBridgePublished, __ATOMIC_ACQUIRE) == 2U) return 0;
    uint32_t expPub = 0U;
    if (!__atomic_compare_exchange_n(&gFpBridgePublished, &expPub, 1U, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return (__atomic_load_n(&gFpBridgePublished, __ATOMIC_ACQUIRE) == 2U) ? 0 : kFpErrBusy;
    }
    if (!&pdx_fp_userclient_static_init || !&pdx_fp_service_start) {
        __atomic_store_n(&gFpBridgePublished, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&gFpBridgePublishPending, 1U, __ATOMIC_RELEASE);
        return kFpErrNoDev;
    }

    // N-D (R6): the C++ static initializer constructs OSMetaClass globals and must run AT MOST once.
    // A failed postModLoad is terminal (no retry => no double metaclass construction).
    if (__atomic_load_n(&gFpMetaLoaded, __ATOMIC_ACQUIRE) == 3U) {
        __atomic_store_n(&gFpBridgePublished, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&gFpBridgePublishPending, 0U, __ATOMIC_RELEASE);
        return kFpErrIo;
    }
    if (__atomic_load_n(&gFpMetaLoaded, __ATOMIC_ACQUIRE) != 2U) {
        uint32_t expMeta = 0U;
        if (__atomic_compare_exchange_n(&gFpMetaLoaded, &expMeta, 1U, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
            if (!handle) {
                // N-D (R6): older XNU returns NULL with sStalledClassesLock still held;
                // postModLoad(NULL) is the only path that releases it (returns kOSMetaClassInternal).
                (void)OSMetaClass::postModLoad(nullptr);
                __atomic_store_n(&gFpMetaLoaded, 0U, __ATOMIC_RELEASE);
                __atomic_store_n(&gFpBridgePublished, 0U, __ATOMIC_RELEASE);
                __atomic_store_n(&gFpBridgePublishPending, 1U, __ATOMIC_RELEASE);
                return kFpErrNoMem;
            }
            pdx_fp_userclient_static_init();
            if (OSMetaClass::postModLoad(handle) != kOSReturnSuccess) {
                __atomic_store_n(&gFpMetaLoaded, 3U, __ATOMIC_RELEASE);
                __atomic_store_n(&gFpBridgePublished, 0U, __ATOMIC_RELEASE);
                __atomic_store_n(&gFpBridgePublishPending, 0U, __ATOMIC_RELEASE);
                return kFpErrIo;
            }
            __atomic_store_n(&gFpMetaLoaded, 2U, __ATOMIC_RELEASE);
        } else if (__atomic_load_n(&gFpMetaLoaded, __ATOMIC_ACQUIRE) != 2U) {
            __atomic_store_n(&gFpBridgePublished, 0U, __ATOMIC_RELEASE);
            __atomic_store_n(&gFpBridgePublishPending, 1U, __ATOMIC_RELEASE);
            return kFpErrBusy;
        }
    }

    const int rc = pdx_fp_service_start();
    if (rc != 0) {
        __atomic_store_n(&gFpBridgePublished, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&gFpBridgePublishPending, 1U, __ATOMIC_RELEASE);
        return rc;
    }
    __atomic_store_n(&gFpBridgePublished, 2U, __ATOMIC_RELEASE);
    return 0;
}

// P0-22 + P0-23: Arm verify WOT with gFpBridgeWotDispatchEn enabled BEFORE hardware IRQ!
static int fpBridgeArmVerifyLocked(F2Session *s, uint32_t *outListenState, bool rearming = false) {
    if (outListenState) *outListenState = kFpListenFailed;
    if (!s || !s->initialized || !s->verifyActive) {
        __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
        return kFpErrNoDev;
    }
    __atomic_store_n(&gFpBridgeWotDispatchEn, 1U, __ATOMIC_RELEASE);
    const int rc = s->verifyStep(F2SubCmd::VerifyStepArm);
    const F2VerifyStepResult v = s->lastVerify;
    pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));

    if (rc == 0 && v.wotArmed) {
        if (outListenState) *outListenState = kFpListenWotArmed;
        return 0;
    }
    __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
    if (rc == kFpErrBusy) {
        if (outListenState) *outListenState = kFpListenWaitLift;
        return rearming && fpReadGpio40LvlSafe() != 0U ? rc : 0;
    }
    if (rc == 0 && v.ftc == kBixFtcDone) {
        if (outListenState) *outListenState = kFpListenImmediateSample;
        return 0;
    }
    if (rc == 0) {
        // Non-WOT non-ftc4 transient capture: DO NOT pretend WotArmed; wait-lift & re-arm!
        if (outListenState) *outListenState = kFpListenWaitLift;
        return 0;
    }
    if (outListenState) *outListenState = kFpListenFailed;
    return rc;
}

// P0-22 + P0-23: Arm enroll WOT with gFpBridgeWotDispatchEn enabled BEFORE hardware IRQ!
static int fpBridgeArmEnrollLocked(F2Session *s, uint32_t *outListenState, bool rearming = false) {
    if (outListenState) *outListenState = kFpListenFailed;
    if (!s || !s->initialized || !s->enrollActive) {
        __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
        return kFpErrNoDev;
    }
    __atomic_store_n(&gFpBridgeWotDispatchEn, 1U, __ATOMIC_RELEASE);
    const int rc = s->enrollStep(F2SubCmd::EnrollStepArm);
    const F2EnrollStepResult e = s->lastEnroll;
    pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));

    if (rc == 0 && e.wotArmed) {
        if (outListenState) *outListenState = kFpListenWotArmed;
        return 0;
    }
    __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
    if (rc == kFpErrBusy) {
        if (outListenState) *outListenState = kFpListenWaitLift;
        return rearming && fpReadGpio40LvlSafe() != 0U ? rc : 0;
    }
    if (rc == 0 && e.ftc == kBixFtcDone) {
        if (outListenState) *outListenState = kFpListenImmediateSample;
        return 0;
    }
    if (rc == 0) {
        if (outListenState) *outListenState = kFpListenWaitLift;
        return 0;
    }
    if (outListenState) *outListenState = kFpListenFailed;
    return rc;
}

extern "C" int pdx_fp_bridge_get_state(FpStateOut *out) {
    if (!out) return kFpErrInval;
    if (!fpEnsureLock()) return kFpErrNoMem;
    IOLockLock(gFpLock);
    out->magic = PDX_FP_BRIDGE_MAGIC;
    out->ver   = PDX_FP_BRIDGE_ABI_VERSION;
    F2Session *s = gF2;
    bool wotActive = false;
    if (s) {
        const pdxfp::RamVfsStats vs = s->vfs.stats();
        wotActive          = s->initialized && (s->wotStandbyActive || s->sessionWotWaiting || gIrqArmed);
        out->init          = s->initialized ? 1U : 0U;
        out->stage         = !s->initialized ? kFpStageIdle
                             : s->enrollActive ? kFpStageEnrolling
                             : s->verifyActive ? kFpStageMatchArmed
                             : kFpStageReady;
        out->wotArmed      = wotActive ? 1U : 0U;
        out->spiOpen       = s->spiOpened ? 1U : 0U;
        out->enrolledCount = s->regTable.count;
        out->vfsFiles      = static_cast<uint32_t>(vs.fileCount);
        out->vfsUsed       = static_cast<uint32_t>(vs.usedBytes);
        out->lastRc        = s->lastRc;
        out->lastTaRet     = s->lastTaRet;
        out->rpmbDenyCnt   = s->orch.rpmb.denyWriteCnt;
        out->wcDelta       = 0U;
    }
    out->fingerOn = wotActive ? fpReadGpio40LvlSafe() : 0U;
    IOLockUnlock(gFpLock);
    return 0;
}

// P1-18: Strictly propagate list error vs genuine 0 templates; zero output on error!
extern "C" int pdx_fp_bridge_list_templates(FpListOut *out) {
    if (!out) return kFpErrInval;
    if (!fpEnsureLock()) return kFpErrNoMem;
    IOLockLock(gFpLock);
    F2Session *s = gF2;
    int rc = kFpErrNoDev;
    if (s && s->initialized) {
        const bool busyOrArmed = s->verifyActive || s->enrollActive ||
                                 s->wotStandbyActive || s->sessionWotWaiting;
        if (busyOrArmed) {
            // P1-18 (R6): a busy session may only serve an AUTHORITATIVE cached table; a cache that was
            // never loaded (or whose last reload failed) must NOT be reported as "0 templates".
            rc = s->regTableLoaded ? 0 : kFpErrBusy;
        } else {
            rc = s->listTemplates();
        }
        if (rc == 0) {
            out->rc    = 0;
            out->count = s->regTable.count;
            out->valid = (s->regTable.validFlag != 0 || s->regTable.count == 0U) ? 1U : 0U;
            for (uint32_t i = 0; i < PDX_FP_MAX_TEMPLATES; ++i) {
                out->fids[i]  = s->regTable.fids[i];
                out->flags[i] = s->regTable.slotFlags[i];
            }
        } else {
            out->rc    = rc;
            out->count = 0U;
            out->valid = 0U;
            memset(out->fids, 0, sizeof(out->fids));
            memset(out->flags, 0, sizeof(out->flags));
        }
    } else {
        out->rc    = rc;
        out->count = 0U;
        out->valid = 0U;
        memset(out->fids, 0, sizeof(out->fids));
        memset(out->flags, 0, sizeof(out->flags));
    }
    IOLockUnlock(gFpLock);
    return rc;
}

extern "C" int pdx_fp_bridge_start_match(uint32_t flags, uint32_t mode, uint32_t *outListenState) {
    const bool waitLiftFirst = ((flags & 0x80000000U) != 0U);
    (void)mode;
    if (outListenState) *outListenState = kFpListenFailed;
    if (!fpEnsureLock()) return kFpErrNoMem;
    IOLockLock(gFpLock);
    F2Session *s = gF2;
    int rc = kFpErrNoDev;
    if (s && s->initialized) {
        __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
        rc = s->verifyStart();
        if (rc == 0) {
            if (waitLiftFirst) {
                // P0-30 recovery: open verify session without arming WOT so worker polls 0x0021(2) first.
                if (outListenState) *outListenState = kFpListenWaitLift;
            } else {
                rc = fpBridgeArmVerifyLocked(s, outListenState);
                if (rc != 0) {
                    (void)s->verifyEnd();
                    if (outListenState) *outListenState = kFpListenFailed;
                }
            }
        }
        pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));
    } else {
        __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
    }
    IOLockUnlock(gFpLock);
    return rc;
}

extern "C" int pdx_fp_bridge_stop(void) {
    if (!fpEnsureLock()) return kFpErrNoMem;
    IOLockLock(gFpLock);
    __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
    F2Session *s = gF2;
    int rc = 0;
    if (s && s->initialized) {
        if (s->enrollActive) rc = s->enrollEnd();
        if (s->verifyActive) {
            const int vrc = s->verifyEnd();
            if (rc == 0) rc = vrc;
        }
        (void)fpHalSetGpio40Irq(nullptr, false, false, true);
        pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));
    }
    IOLockUnlock(gFpLock);
    return rc;
}

// 1: the first enrollment after a boot exchanges the stored handle for a HAT by itself.
// NOT read-only: GK_NEW_VERIFY writes RPMB blocks 128..129, twice when it succeeds
// (write counter +2 on the device, runs/nm-fp-f2) and once when it fails. The RAII gate
// opens that write, it does not prevent it. Off unless the owner accepts those writes.
#ifndef PDX_FP_ENROLL_ONDEMAND_HAT
#define PDX_FP_ENROLL_ONDEMAND_HAT 0
#endif
#if PDX_FP_ENROLL_ONDEMAND_HAT
static int fpEnsureEnrollHatLocked(F2Session *s) {
    static unsigned misses = 0U;   // gFpLock. A handle that keeps failing must not run into the TA's throttle.
    if (s->hasGkHat) { misses = 0U; return 0; }
    if (!s->hasGkHandle || misses >= 3U) return kFpErrPerm;
    const int rc = s->gkVerify();
    if (rc == 0 && s->hasGkHat) { misses = 0U; return 0; }
    ++misses;
    return rc != 0 ? rc : kFpErrPerm;
}
#endif

extern "C" int pdx_fp_bridge_enroll_start(uint32_t userId, uint32_t slotHint, uint32_t *outListenState) {
    (void)userId;
    (void)slotHint;
    if (outListenState) *outListenState = kFpListenFailed;
    if (!fpEnsureLock()) return kFpErrNoMem;
    IOLockLock(gFpLock);
    F2Session *s = gF2;
    int rc = kFpErrNoDev;
    if (s && s->initialized) {
#if PDX_FP_ENROLL_ONDEMAND_HAT
        rc = fpEnsureEnrollHatLocked(s);
        if (rc != 0) {
#else
        if (!s->hasGkHat) {
            rc = kFpErrPerm;
#endif
            __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
        } else {
            __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
            gFpEnrollProgress.reset();
            rc = s->enrollStart();
            if (rc == 0) {
                memcpy(gFpPreEnrollFids, s->preEnrollFids, sizeof(gFpPreEnrollFids));
                rc = fpBridgeArmEnrollLocked(s, outListenState);
                if (rc != 0) {
                    (void)s->enrollEnd();
                    if (outListenState) *outListenState = kFpListenFailed;
                }
            }
            pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));
        }
    } else {
        __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
    }
    IOLockUnlock(gFpLock);
    return rc;
}

extern "C" int pdx_fp_bridge_delete(uint32_t fid, uint32_t deleteAll,
                                    uint32_t *outDeleted, uint32_t *outRemain) {
    if (!fpEnsureLock()) return kFpErrNoMem;
    IOLockLock(gFpLock);
    __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
    F2Session *s = gF2;
    int rc = kFpErrNoDev;
    uint32_t deleted = 0U;
    if (s && s->initialized) {
        rc = s->deleteTemplates(fid, deleteAll != 0U, &deleted);
        if (!rc && deleted) rc=fpCheckpoint(s,true);
        if (outDeleted) *outDeleted = deleted;
        if (outRemain)  *outRemain  = s->regTable.count;
        pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));
    }
    IOLockUnlock(gFpLock);
    return rc;
}

// P0-30 / P0-02 / P0-22 / P1-13 / P1-14 / P1-26 / P1-32: Full sensor step handler.
// NEVER emits kFpEvtFingerOff from capture phase; delegates lift confirmation to worker WaitLift!
extern "C" bool pdx_fp_capture_cancelled();
static bool fpWaitForRetry(F2Session *s,uint32_t frames,int rc,bool done,bool armed,
                           bool &lifted) {
    using namespace pdx_fp_bridge;
    if (!fpRetryFrame(frames,rc,done,armed,true,pdx_fp_capture_cancelled())) return false;
    const uint64_t start=nowNs();
    auto waitSpacing=[&]() -> bool {
        uint32_t left=fpRemainingDelayUs((nowNs()-start)/1000ULL,kFpFrameDelayMs*1000U);
        while (left>0U) {
            if (pdx_fp_capture_cancelled()) return false;
            const uint32_t slice=left>5000U?5000U:left;
            IOSleep((slice+999U)/1000U);
            left-=slice;
        }
        return !pdx_fp_capture_cancelled();
    };
    if (fpReadGpio40LvlSafe()) {
        if (!waitSpacing()) return false;
        if (fpReadGpio40LvlSafe()) return true;
    }
    const bool verify=s->verifyActive;
    const int pr=verify ? s->verifyStep(F2SubCmd::VerifyStepOff)
                        : s->enrollStep(F2SubCmd::EnrollStepOff);
    const bool valid=verify ? s->lastVerify.hasRvt : s->lastEnroll.hasRet;
    const uint32_t img=verify ? s->lastVerify.imgStatus : s->lastEnroll.imgStatus;
    const uint32_t pin=fpReadGpio40LvlSafe();
    lifted=valid && fpIsIndependentFingerLiftConfirmed(kFpPhaseWaitLift,pr,img,pin);
    const bool retry=fpRetryAfterProbe6(frames,pr,valid,img,pin,pdx_fp_capture_cancelled());
    pdx_trace6(4,frames,pr,valid,img,pin,lifted,retry,verify);
    fpSecureZero(s->rspBuf,sizeof(s->rspBuf));
    return retry && waitSpacing();
}

static void traceVer6(const F2VerifyStepResult &v,unsigned frame,int rc) {
    pdx_trace6(2,frame,rc,v.capFtc,v.capImg,v.ftm,v.imgStatus,
        (v.matched?1u:0u)|(v.wotArmed?2u:0u)|(v.hasRvt?4u:0u)|(v.hasHat?8u:0u)|
        (fpReadGpio40LvlSafe()<<4),v.matchErr);
}
static void traceEnr6(const F2EnrollStepResult &e,unsigned frame,int rc) {
    pdx_trace6(3,frame,rc,e.ftc,e.imgStatus,e.ftx,e.pct,
        (e.committed?1u:0u)|(e.wotArmed?2u:0u)|(e.hasRet?4u:0u)|
        (fpReadGpio40LvlSafe()<<4),e.errCode);
}
extern "C" int pdx_fp_bridge_handle_wot_work(uint64_t isrTsNs, uint32_t fromImmediate,
                                             uint32_t matchFlags, FpEvent *outEvents,
                                             uint32_t maxEvents, uint32_t *outCount,
                                             uint32_t *outWcDelta, uint32_t *outNextAction) {
    if (outCount) *outCount = 0U;
    if (outWcDelta) *outWcDelta = 0U;
    if (outNextAction) *outNextAction = kFpWorkNone;
    if (!outEvents || maxEvents == 0U) return kFpErrInval;
    if (!fpEnsureLock()) return kFpErrNoMem;
    IOLockLock(gFpLock);
    F2Session *s = gF2;
    if (!s || !s->initialized || (!s->verifyActive && !s->enrollActive)) {
        __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
        IOLockUnlock(gFpLock);
        return kFpErrNoDev;
    }

    uint32_t wcPre = 0U, wcPost = 0U;
    bool wcPreOk = false, wcPostOk = false;
    const uint64_t begin6=nowNs();
    const uint32_t age6=begin6>=isrTsNs ? static_cast<uint32_t>((begin6-isrTsNs)/1000ULL) : 0U;
    pdx_trace6(1,gStorm.totalIrqs,s->verifyActive,s->enrollActive,fromImmediate,
               fpReadGpio40LvlSafe(),age6,matchFlags,0);
    (void)fpReadSingleWCounter(0xF3U, &wcPre, &wcPreOk);
    // Include preflight latency in the initial settling time.
    const auto settle6=pdx_fp_bridge::fpRemainingDelayUs((nowNs()-begin6)/1000ULL+age6,22000U);
    if (!fromImmediate && !(matchFlags & PDX_FP_MATCH_FLAG_PRESENCE_ONLY) && settle6)
        IOSleep((settle6+999U)/1000U);
    if (pdx_fp_capture_cancelled()) { IOLockUnlock(gFpLock); return kFpErrBusy; }
    bool lifted6=false;


    uint32_t n = 0U;
    uint32_t nextAct = kFpWorkNone;
    int rc = 0;

    if (s->verifyActive) {
        const bool presenceOnly = ((matchFlags & PDX_FP_MATCH_FLAG_PRESENCE_ONLY) != 0U);
        const bool autoRearm    = ((matchFlags & PDX_FP_MATCH_FLAG_AUTO_REARM) != 0U);
        if (presenceOnly) {
            // P1-26: Presence-only WOT detection — disarm WOT, emit WotTouch, poll independent WaitLift!
            __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
            s->disarmSessionWotBeforeSpi();
            (void)s->ensureSpiPower(true);
            FpEvent ev = {};
            ev.timestampNs = isrTsNs ? isrTsNs : nowNs();
            ev.type        = kFpEvtWotTouch;
            ev.phase       = kFpPhaseCapture;
            ev.evtFlags    = PDX_FP_EVT_FLAG_PRESENCE_ONLY;
            if (n < maxEvents) outEvents[n++] = ev;
            nextAct = autoRearm ? kFpWorkWaitLiftThenRearm : kFpWorkWaitLiftThenEndVer;
        } else {
            if (fromImmediate != 0U) {
                __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
                rc = s->verifyStep(F2SubCmd::VerifyStepMatch);
            } else {
                // Keep dispatch armed during VerifyStepAuto in case THL recalib re-arms WOT internally!
                __atomic_store_n(&gFpBridgeWotDispatchEn, 1U, __ATOMIC_RELEASE);
                rc = s->verifyStep(F2SubCmd::VerifyStepAuto);
            }
            F2VerifyStepResult v = s->lastVerify;
            uint32_t confirmedMisses = (rc == 0 && v.ftm == kBixFtmNotMatch) ? 1U : 0U;
            uint32_t frames = 1U;
            traceVer6(v,frames,rc);
            while (fpWaitForRetry(s,frames,rc,v.matched,v.wotArmed,lifted6)) {
                pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));
                __atomic_store_n(&gFpBridgeWotDispatchEn, 1U, __ATOMIC_RELEASE);
                rc = s->verifyStep(F2SubCmd::VerifyStepAuto);
                v = s->lastVerify;
                ++frames;
                traceVer6(v,frames,rc);
                if (rc == 0 && v.ftm == kBixFtmNotMatch) ++confirmedMisses;
            }
            pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));

            if (rc == 0 && v.wotArmed) {
                // THL auto-recalibration already re-armed WOT: keep dispatch=1, emit 0 events!
                nextAct = kFpWorkNone;
            } else {
                __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
                if (rc == kFpErrBusy) {
                    nextAct = kFpWorkWaitLiftThenRearm;
                    rc = 0;
                } else if (rc == 0 && v.matched) {
                    // P0-30: Do NOT emit FingerOff from v.imgStatus==0! Keep verifyActive open so
                    // worker polls independent 0x0021(2) WaitLift and then calls verifyEnd()!
                    FpEvent ev = {};
                    ev.timestampNs = isrTsNs ? isrTsNs : nowNs();
                    ev.type        = kFpEvtMatch;
                    ev.fid         = v.matchedFid;
                    ev.imgStatus   = v.imgStatus;
                    ev.ftm         = v.ftm;
                    ev.phase       = kFpPhaseCapture;
                    if (n < maxEvents) outEvents[n++] = ev;
                    nextAct = kFpWorkWaitLiftThenEndVer;
                } else if (rc == 0 && (confirmedMisses == 3U || (confirmedMisses && lifted6))) {
                    FpEvent ev = {};
                    ev.timestampNs = isrTsNs ? isrTsNs : nowNs();
                    ev.type        = kFpEvtNoMatch;
                    ev.imgStatus   = v.imgStatus;
                    ev.ftm         = v.ftm;
                    ev.phase       = kFpPhaseCapture;
                    if (n < maxEvents) outEvents[n++] = ev;
                    nextAct = kFpWorkWaitLiftThenRearm;
                } else if (rc == 0) {
                    // An incomplete burst is not a definitive rejection.
                    nextAct = kFpWorkWaitLiftThenRearm;
                } else {
                    FpEvent ev = {};
                    ev.timestampNs = isrTsNs ? isrTsNs : nowNs();
                    ev.type        = kFpEvtError;
                    ev.code        = static_cast<uint32_t>(rc);
                    ev.imgStatus   = v.imgStatus;
                    ev.phase       = kFpPhaseCapture;
                    if (n < maxEvents) outEvents[n++] = ev;
                    (void)s->verifyEnd();
                    nextAct = kFpWorkNone;
                }
            }
        }
        pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));
    } else if (s->enrollActive) {
        const uint32_t priorPct = s->lastEnroll.pct;
        if (fromImmediate != 0U) {
            __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
            rc = s->enrollStep(F2SubCmd::EnrollStepProc);
            if (rc == 0 && s->lastEnroll.ftx == kBixFtxDone) {
                rc = s->enrollStep(F2SubCmd::EnrollStepCommit);
            }
        } else {
            __atomic_store_n(&gFpBridgeWotDispatchEn, 1U, __ATOMIC_RELEASE);
            rc = s->enrollStep(F2SubCmd::EnrollStepAuto);
        }
        F2EnrollStepResult e = s->lastEnroll;
        uint32_t frames = 1U;
        traceEnr6(e,frames,rc);
        while (fpWaitForRetry(s,frames, rc, e.committed || e.ftc == kBixFtcDone || e.ftx == kBixFtxDuplicate || e.pct > priorPct, e.wotArmed,lifted6)) {
            pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));
            __atomic_store_n(&gFpBridgeWotDispatchEn, 1U, __ATOMIC_RELEASE);
            rc = s->enrollStep(F2SubCmd::EnrollStepAuto);
            e = s->lastEnroll;
            ++frames;
            traceEnr6(e,frames,rc);
        }
        pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));

        if (rc == 0 && e.wotArmed) {
            // P1-32: THL auto-recalibration re-armed WOT (pct=0, wot_armed=1):
            // NEVER emit regressed 0% progress; keep dispatch=1 and wait for next touch!
            uint32_t unusedPct = 0U;
            (void)gFpEnrollProgress.evaluateStep(true, false, e.ftx, e.pct, &unusedPct);
            nextAct = kFpWorkNone;
        } else {
            __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
            if (rc == kFpErrBusy) {
                nextAct = kFpWorkWaitLiftThenRearm;
                rc = 0;
            } else if (rc == 0 && e.committed) {
                // P1-13 + P1-14: Verify set-difference fid, close enroll cleanly, refresh regTable!
                uint32_t newFid = pdx_fp_bridge::fpDiffNewEnrolledFid(
                    gFpPreEnrollFids, s->regTable.fids, s->nextEnrollFid);
                if (newFid == 0U) newFid = e.fid;
                (void)s->enrollEnd();
                (void)s->listTemplates();
                if (newFid == 0U) {
                    FpEvent ev = {};
                    ev.timestampNs = isrTsNs ? isrTsNs : nowNs();
                    ev.type        = kFpEvtError;
                    ev.code        = static_cast<uint32_t>(kFpErrProto);
                    ev.phase       = kFpPhaseCommit;
                    if (n < maxEvents) outEvents[n++] = ev;
                    rc = kFpErrProto;
                } else {
                    uint32_t emitPct = 100U;
                    (void)gFpEnrollProgress.evaluateStep(false, true, e.ftx, 100U, &emitPct);
                    FpEvent ev = {};
                    ev.timestampNs = isrTsNs ? isrTsNs : nowNs();
                    rc=fpCheckpoint(s,true);
                    ev.type=rc?kFpEvtError:kFpEvtEnrollComplete;
                    ev.code=static_cast<uint32_t>(rc);
                    ev.fid         = rc?0:newFid;
                    ev.pct         = emitPct;
                    ev.imgStatus   = e.imgStatus;
                    ev.ftx         = e.ftx;
                    ev.phase       = kFpPhaseCommit;
                    if (n < maxEvents) outEvents[n++] = ev;
                }
                nextAct = kFpWorkNone;
            } else if (rc == 0) {
                uint32_t emitPct = 0U;
                if (gFpEnrollProgress.evaluateStep(false, false, e.ftx, e.pct, &emitPct)) {
                    FpEvent ev = {};
                    ev.timestampNs = isrTsNs ? isrTsNs : nowNs();
                    ev.type        = kFpEvtEnrollProgress;
                    ev.pct         = emitPct;
                    ev.imgStatus   = e.imgStatus;
                    ev.ftx         = e.ftx;
                    ev.phase       = kFpPhaseCapture;
                    if (n < maxEvents) outEvents[n++] = ev;
                    nextAct = kFpWorkWaitLiftThenRearm;
                } else {
                    // Non-effective frame (e.g. b13 line 34 img=22 ftc=2 ftx=0): re-arm without 0% regression!
                    nextAct = kFpWorkRearmNow;
                }
            } else {
                // P1-14: Commit or enroll failure -> close enroll, refresh regTable, emit kFpEvtError!
                (void)s->enrollEnd();
                (void)s->listTemplates();
                FpEvent ev = {};
                ev.timestampNs = isrTsNs ? isrTsNs : nowNs();
                ev.type        = kFpEvtError;
                ev.code        = static_cast<uint32_t>(rc);
                ev.imgStatus   = e.imgStatus;
                ev.ftx         = e.ftx;
                ev.phase       = kFpPhaseCommit;
                if (n < maxEvents) outEvents[n++] = ev;
                nextAct = kFpWorkNone;
            }
        }
        pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));
    }

    (void)fpReadSingleWCounter(0xF4U, &wcPost, &wcPostOk);
    if (outWcDelta) {
        if (&native_ufs_rpmb_cmd_ro && (!wcPreOk || !wcPostOk)) {
            *outWcDelta = 0xFFFFFFFFU;
        } else if (wcPreOk && wcPostOk && wcPost != wcPre) {
            *outWcDelta = (wcPost > wcPre) ? (wcPost - wcPre) : 1U;
        } else {
            *outWcDelta = 0U;
        }
    }
    if (outCount) *outCount = n;
    pdx_trace6(5,n ? outEvents[0].type : 0U,rc,nextAct,n,
               outWcDelta ? *outWcDelta : ~0U, lifted6,pdx_fp_capture_cancelled(),
               static_cast<uint32_t>((nowNs()-begin6)/1000ULL));
    if (outNextAction) *outNextAction = nextAct;
    IOLockUnlock(gFpLock);
    return rc;
}

// P0-30: Independent finger-lift polling using 0x0021(2) / 0x0011(2) ONLY!
extern "C" int pdx_fp_bridge_poll_finger_lift(uint32_t *outImgStatus, uint32_t *outGpio40Lvl,
                                              uint32_t *outLifted) {
    if (outImgStatus) *outImgStatus = 0U;
    if (outGpio40Lvl) *outGpio40Lvl = 1U;
    if (outLifted)    *outLifted    = 0U;
    if (!fpEnsureLock()) return kFpErrNoMem;
    IOLockLock(gFpLock);
    __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
    F2Session *s = gF2;
    int rc = kFpErrNoDev;
    uint32_t img = 16U;
    uint32_t g40 = 1U;
    if (s && s->initialized) {
        if (s->verifyActive) {
            rc = s->verifyStep(F2SubCmd::VerifyStepOff);
            img = s->lastVerify.imgStatus;
        } else if (s->enrollActive) {
            rc = s->enrollStep(F2SubCmd::EnrollStepOff);
            img = s->lastEnroll.imgStatus;
        }
        g40 = fpReadGpio40LvlSafe();
        pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));
    }
    const bool lifted = pdx_fp_bridge::fpIsIndependentFingerLiftConfirmed(kFpPhaseWaitLift, rc, img, g40);
    if (outImgStatus) *outImgStatus = img;
    if (outGpio40Lvl) *outGpio40Lvl = g40;
    if (outLifted)    *outLifted    = lifted ? 1U : 0U;
    IOLockUnlock(gFpLock);
    return rc;
}

extern "C" int pdx_fp_bridge_rearm_wot(uint32_t *outListenState) {
    if (outListenState) *outListenState = kFpListenFailed;
    if (!fpEnsureLock()) return kFpErrNoMem;
    IOLockLock(gFpLock);
    F2Session *s = gF2;
    int rc = kFpErrNoDev;
    if (s && s->initialized) {
        if (s->verifyActive) {
            rc = fpBridgeArmVerifyLocked(s, outListenState, true);
        } else if (s->enrollActive) {
            rc = fpBridgeArmEnrollLocked(s, outListenState, true);
        }
        pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));
    }
    IOLockUnlock(gFpLock);
    return rc;
}

extern "C" int pdx_fp_bridge_finish_verify_after_lift(void) {
    if (!fpEnsureLock()) return kFpErrNoMem;
    IOLockLock(gFpLock);
    __atomic_store_n(&gFpBridgeWotDispatchEn, 0U, __ATOMIC_RELEASE);
    F2Session *s = gF2;
    int rc = 0;
    if (s && s->initialized && s->verifyActive) {
        rc = s->verifyEnd();
        pdx_fp_bridge::fpSecureZero(s->rspBuf, sizeof(s->rspBuf));
    }
    IOLockUnlock(gFpLock);
    return rc;
}
