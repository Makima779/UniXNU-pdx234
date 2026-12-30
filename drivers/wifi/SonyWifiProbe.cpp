// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 WCN7850 / PCIe0 Phase 1 (wifi=1 read-only) + Phase 2 (wifi=2 power-up & link train).
// Guards QEMU via gPhysBase; never disables UFS-shared L1E/L3E supplies.
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IORegistryEntry.h>
#include <libkern/c++/OSMetaClass.h>
#include <mach/kmod.h>
#include <sys/errno.h>
#include <sys/kern_control.h>
#include <sys/kpi_mbuf.h>
#include <stdarg.h>
#include <kern/thread.h>
#include <mach/mach_time.h>
#include <pexpert/pexpert.h>
#include <stdint.h>
#include <string.h>
#include "WifiPcieTables.h"
extern "C" {
#include "BootResetCore.h"
#include "SonyCommandDb.h"
#include "SonyRpmh.h"
#include "MhiBoot.h"
#include "WifiFirmware.h"
#include "../ath12k-wifi/include/nw_abi.h"
#include "../ath12k-wifi/include/nw_control_endpoint.h"
extern struct nw_wifi_stats nw_wifi_stats;
void thread_yield_to_preemption(void);
}

#include <sys/sysctl.h>
#include "WifiL1.h"
#include "../PdxIdlePace.h"
extern "C" unsigned nw_wifi_wait_ms(unsigned maximum);
extern "C" unsigned nw_wifi_pm_sample(unsigned action);
extern "C" {
static unsigned wifiRequested, wifiState;
static int wifi_l1_ctl SYSCTL_HANDLER_ARGS {
    (void)oidp; (void)arg1;
    unsigned value = __atomic_load_n(arg2 ? &wifiState : &wifiRequested, __ATOMIC_ACQUIRE);
    int rc = SYSCTL_OUT(req, &value, sizeof(value));
    if (rc || !req->newptr) return rc;
    if (arg2) return EPERM;
    rc = SYSCTL_IN(req, &value, sizeof(value));
    if (rc || value > 1) return rc ? rc : EINVAL;
    __atomic_store_n(&wifiRequested, value, __ATOMIC_RELEASE);
    return 0;
}
SYSCTL_PROC(_kern, OID_AUTO, pdx_wifi_l1, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
            NULL, 0, wifi_l1_ctl, "IU", "Allow ASPM L1 during MHI M2");
SYSCTL_PROC(_kern, OID_AUTO, pdx_wifi_l1_state, CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_LOCKED,
            NULL, 1, wifi_l1_ctl, "IU", "Low byte state, high bits verified wakes");
}

extern "C" unsigned long gPhysBase;
// [0] stage (1..3 RO, 10..17 Phase 2; negative = failed step)
// [1] vote8, [2] vote0, [3] pcie0 gdsc, [4] phy gdsc, [5] halt mask, [6] gpios
// [7] parf ltssm, [8] dbi id, [9] link ctrl/sts, [10] parf phy ctrl
// [11..16] cmd-db rail addrs: smpg5, ldob15, smpg2, smpe4, smpg4, smpg6
// [17] cmddb magic|found, [18] endpoint vendor/dev (expect 0x110717cb), [19] link_ms | (rpmh_err << 16)
extern "C" {
volatile uint32_t native_sony_wifi_stats[20];
volatile uint32_t native_sony_wifi_ep[16];
volatile uint32_t native_sony_wifi_mhi[16];
volatile uint32_t native_sony_wifi_diag[24];
volatile uint32_t native_sony_wifi_nw[12];
volatile uint32_t native_sony_wifi_net[4];
extern kmod_info_t g_kernel_kmod_info;
void native_wifi_net_static_init(void) __asm__("__GLOBAL__sub_I_WifiNet.cpp");
void sheng_wifi_net_start(const uint8_t mac[6]);
char native_sony_wifi_ssids[1]; /* empty C string for legacy readers, no producer */
char native_sony_wifi_log[16][160];
volatile uint32_t native_sony_wifi_log_n;
// NM-R47: event ring without the periodic statistics, and the link as the module reports it.
char native_sony_wifi_ev[64][160];
volatile uint32_t native_sony_wifi_ev_n;
volatile uint32_t native_sony_wifi_link[6];   // state, result, freq MHz, signal dBm, tx rate 100 kbps, link-state updates
char native_sony_wifi_link_ssid[33];
char native_sony_wifi_link_text[160];
extern int native_ufs_extra_fault(uint32_t *out) __attribute__((weak_import));
extern volatile uint32_t native_ufs_extra_stream __attribute__((weak_import));
extern uint8_t *native_ufs_extra_va __attribute__((weak_import));
extern volatile uint32_t native_ufs_extra_iova __attribute__((weak_import));
extern volatile uint32_t native_ufs_extra_bytes __attribute__((weak_import));
int sony_wifi_firmware_read(const char *name, uint8_t **data, size_t *size);
}

namespace {
constexpr uint64_t kGcc = 0x100000, kTlmm = 0xf100000, kParf = 0x1c00000, kDbi = 0x60000000;
constexpr uint64_t kPhy = 0x1c06000, kTcsrClkref = 0x1fd5000, kAtu = 0x60001000, kConfig = 0x60100000;
constexpr uint64_t kCmdDb = 0x81c60000, kCmdDbSize = 0x20000, kRscDrv = 0x17a20000;
constexpr uint32_t kRscTcs = 0xd00;
constexpr uint64_t kSpmiCore = 0xc400000, kSpmiObs = 0xc440000, kSpmiChn = 0xc500000, kSpmiCnfg = 0xc42d000;
constexpr uint32_t kSleepClkPpid = 0x0ba;

constexpr uint32_t kVote8 = 0x52008, kVote0 = 0x52000, kGdsc = 0x6b004, kPhyGdsc = 0x6c000, kCollapse = 0x52020;
constexpr uint32_t kBranches[] = {
    0x6b020, 0x6b02c, 0x6b038, 0x6b03c, 0x6b048,
    0x6b01c, 0x10030, 0x1003c, 0x1004c, 0x6b054
};
constexpr uint32_t kNeeded = 0xf;
constexpr uint32_t kPcieBcr = 0x6b000, kPhyBcr = 0x6c01c, kPipeMux = 0x6b070, kAuxRcg = 0x6b074, kRchngRcg = 0x6b058;
constexpr uint32_t kVote8Bits = 0x7f, kVote0Bits = (1u << 12) | (1u << 19) | (1u << 22);
constexpr uint32_t kParfSysCtrl = 0x0, kParfPmCtrl = 0x20, kParfPhyCtrl = 0x40, kParfMhiClockReset = 0x174;
constexpr uint32_t kParfAxiHalt = 0x1a8, kParfLtssm = 0x1b0, kParfDbiBase = 0x350, kParfDbiBaseHi = 0x354;
constexpr uint32_t kParfSlvSpace = 0x358, kParfSlvSpaceHi = 0x35c, kSlvSpaceBytes = 0x80000000;
constexpr uint32_t kParfAtuBase = 0x634, kParfAtuBaseHi = 0x638, kParfDeviceType = 0x1000;
constexpr uint32_t kCommand = 0x4, kBusNumbers = 0x18, kLinkControl = 0x80, kPortDebug0 = 0x728, kPortDebug1 = 0x72c;

// PDX234 live.dtb: WLAN_EN=80, SW_CTRL=83 (0x53), PERST#=94, CLKREQ#=95
constexpr unsigned kGpios[4] = {80, 83, 94, 95};
constexpr unsigned kWlanEn = 80, kPerst = 94, kClkReq = 95;
struct RailSpec { const char *name; uint32_t mv; };
// PDX234 SonyWcnPower.c voltages
constexpr RailSpec kRails[6] = {
    {"smpg5", 1000}, {"ldob15", 1800}, {"smpg2", 980},
    {"smpe4",  950}, {"smpg4",  1350}, {"smpg6", 1900},
};

struct Window { IOMemoryMap *map; volatile uint32_t *va; };
bool mapWin(Window &w, uint64_t base, uint64_t size, IOOptionBits opt = kIOMapInhibitCache) {
    IODeviceMemory *mem = IODeviceMemory::withRange(base, size);
    w.map = mem ? mem->map(kIOMapAnywhere | opt) : nullptr;
    if (mem) mem->release();
    w.va = w.map ? reinterpret_cast<volatile uint32_t *>(w.map->getVirtualAddress()) : nullptr;
    return w.va != nullptr;
}
void relWin(Window &w) { if (w.map) w.map->release(); w = {}; }

void setPin(volatile uint32_t *tlmm, unsigned pin, uint32_t cfg, int level) {
    if (level >= 0) tlmm[(pin * 0x1000 + 4) / 4] = level ? 2u : 0u;
    tlmm[pin * 0x1000 / 4] = cfg;
    if (level >= 0) tlmm[(pin * 0x1000 + 4) / 4] = level ? 2u : 0u;
    __asm__ volatile("dsb sy" ::: "memory");
}
uint32_t readGpios(volatile uint32_t *tlmm) {
    uint32_t g = 0;
    for (unsigned i = 0; i < 4; ++i) g |= (tlmm[(kGpios[i] * 0x1000 + 4) / 4] & 3u) << (8 * i);
    return g;
}
bool waitClear(volatile uint32_t *reg, uint32_t mask, unsigned tries) {
    for (unsigned i = 0; i < tries; ++i) {
        if (!(*reg & mask)) return true;
        IODelay(100);
    }
    return !(*reg & mask);
}
void pulseReset(volatile uint32_t *gcc, uint32_t bcr) {
    gcc[bcr / 4] |= 1u; __asm__ volatile("dsb sy" ::: "memory"); IODelay(1000);
    gcc[bcr / 4] &= ~1u; __asm__ volatile("dsb sy" ::: "memory"); IODelay(1000);
}

uint32_t rpmhRd(void *ctx, uint32_t off) { return static_cast<volatile uint32_t *>(ctx)[off / 4]; }
void rpmhWr(void *ctx, uint32_t off, uint32_t v) {
    static_cast<volatile uint32_t *>(ctx)[off / 4] = v;
    __asm__ volatile("dsb sy" ::: "memory");
}
void rpmhDelay(void *, uint32_t us) { IODelay(us); }

void enableSleepClock() {
    Window core = {}, cnfg = {}, obs = {}, chn = {};
    if (!mapWin(core, kSpmiCore, 0x3000) || !mapWin(cnfg, kSpmiCnfg, 0x4000)) {
        relWin(cnfg); relWin(core); return;
    }
    const uint32_t apids = core.va[BR_FEATURES / 4] & BR_FEATURES_APIDS_MASK;
    if (apids && apids <= 1024 &&
        mapWin(obs, kSpmiObs, ((uint64_t)BR_OBS_APID_STRIDE * apids + 0xfff) & ~0xfffull) &&
        mapWin(chn, kSpmiChn, (uint64_t)BR_CHNL_APID_STRIDE * apids)) {
        br_arbiter arb = {};
        arb.ee = 0; arb.core = core.va; arb.cnfg = cnfg.va;
        int apid = -1, owner = -1;
        for (uint32_t i = 0; i < apids; ++i) {
            uint32_t m = core.va[(BR_APID_MAP + 4 * i) / 4];
            if (!m || ((m >> 8) & 0xfff) != kSleepClkPpid) continue;
            apid = (int)i; owner = (int)(cnfg.va[(BR_CNFG_OWNER + 4 * i) / 4] & 7u);
            if (owner == 0) break;
        }
        if (apid >= 0 && owner == 0) {
            uint8_t en = 0, mode = 0, src = 0;
            br_read8(obs.va, &arb, apid, 0x46, &en);
            br_read8(obs.va, &arb, apid, 0x40, &mode);
            br_read8(obs.va, &arb, apid, 0x44, &src);
            if (!((en & 0x80) && (mode & 3) == 1 && (src & 0xf) == 2)) {
                br_write8(chn.va, apid, 0x42, 5);
                br_write8(chn.va, apid, 0x41, 0);
                br_write8(chn.va, apid, 0x44, 2);
                br_write8(chn.va, apid, 0x40, 1);
                br_write8(chn.va, apid, 0x46, 0x80);
            }
        }
    }
    relWin(chn); relWin(obs); relWin(cnfg); relWin(core);
}

int voteRails(const uint8_t *db) {
    Window rsc = {};
    if (!mapWin(rsc, kRscDrv, 0x10000)) return -1;
    sony_rpmh rpmh = {};
    const sony_rpmh_io io = {const_cast<uint32_t *>(rsc.va), rpmhRd, rpmhWr, rpmhDelay, nullptr};
    // DRV 2 (apps_rsc), active TCS mask = 0x7 (TCS 0..2)
    int rc = sony_rpmh_init(&rpmh, &io, kRscTcs, 2, 0x7u);
    if (rc) { relWin(rsc); return rc; }
    for (unsigned i = 0; i < 6; ++i) {
        uint32_t addr = native_sony_wifi_stats[11 + i];
        if (!addr) { relWin(rsc); return 2; }
        uint32_t mode = 7, mv = kRails[i].mv, en = 1;
        rc = sony_rpmh_transfer(&rpmh, addr + 8, true, &mode);
        if (!rc) rc = sony_rpmh_transfer(&rpmh, addr + 0, true, &mv);
        if (!rc) rc = sony_rpmh_transfer(&rpmh, addr + 4, true, &en);
        if (rc) { relWin(rsc); return rc; }
    }
    // Vote PCIe NoC BCM (SN7)
    sony_cmd_resource bcm = {};
    if (!sony_cmd_db_find(db, kCmdDbSize, "SN7", 5, &bcm)) {
        uint32_t unit = 0, width = 0, vcd = 0, vote = 0x400;
        if (!sony_cmd_bcm_aux(&bcm, &unit, &width, &vcd)) {
            const uint64_t scaled = (2000000ULL * width + 15) / 16;
            const uint64_t x = (scaled * 1000 + unit - 1) / unit;
            vote = x < 1 ? 1 : (x > 0x3fff ? 0x3fff : (uint32_t)x);
        }
        uint32_t val = (1u << 30) | (1u << 29) | (vote << 14) | vote;
        (void)sony_rpmh_transfer(&rpmh, bcm.address, true, &val);
    }
    relWin(rsc);
    return 0;
}

constexpr uint64_t kMemBase = 0x60300000ULL, kMemSize = 0x3d00000ULL;

constexpr uint32_t kMhiSegment = 512u * 1024u, kMhiSbl = 512u * 1024u, kMhiMaxSegs = 16u;

struct MhiDma { uint8_t *va; uint64_t pa; size_t bytes; };
uint32_t gMhiDmaUsed = 0;
uint8_t *gMhiCtxVa = nullptr;
uint32_t gMhiWindow = 0xffffffffu;

bool mhiDmaAlloc(MhiDma &b, size_t bytes) {
    if (&native_ufs_extra_va == nullptr || !native_ufs_extra_va || gMhiDmaUsed + bytes > native_ufs_extra_bytes) return false;
    b.va = native_ufs_extra_va + gMhiDmaUsed;
    b.pa = (uint64_t)native_ufs_extra_iova + gMhiDmaUsed;
    b.bytes = bytes;
    gMhiDmaUsed += (uint32_t)((bytes + 4095u) & ~4095ull);
    bzero(b.va, bytes);
    return true;
}

struct MhiBarIo { volatile uint32_t *m; };
uint32_t mhiBarRead(void *ctx, uint32_t reg) { return static_cast<MhiBarIo *>(ctx)->m[reg / 4]; }
void mhiBarWrite(void *ctx, uint32_t reg, uint32_t value) {
    static_cast<MhiBarIo *>(ctx)->m[reg / 4] = value;
    __asm__ volatile("dsb sy" ::: "memory");
}

void mhiPut64(volatile uint32_t *regs, uint32_t lowOffset, uint64_t value) {
    regs[lowOffset / 4] = (uint32_t)value;
    regs[(lowOffset + 4) / 4] = (uint32_t)(value >> 32);
}

uint32_t mhiChipRead(volatile uint32_t *m, uint32_t off) {
    if (off < 0x80000u) return m[off / 4];
    const uint32_t window = (off >> 19) & 0x3fu;
    if (window != gMhiWindow) { m[0x310c / 4] = 0x40000000u | window; (void)m[0x310c / 4]; gMhiWindow = window; }
    if (off >= 0x1e0e100u && off <= 0x1e0effcu) return m[((off - 0x1e0e100u) & 0x7ffffu) / 4];
    return m[(0x80000u + (off & 0x7ffffu)) / 4];
}

void mhiChipWrite(volatile uint32_t *m, uint32_t off, uint32_t value) {
    if (off < 0x80000u) { m[off / 4] = value; __asm__ volatile("dsb sy" ::: "memory"); return; }
    const uint32_t window = (off >> 19) & 0x3fu;
    if (window != gMhiWindow) { m[0x310c / 4] = 0x40000000u | window; (void)m[0x310c / 4]; gMhiWindow = window; }
    if (off >= 0x1e0e100u && off <= 0x1e0effcu) m[((off - 0x1e0e100u) & 0x7ffffu) / 4] = value;
    else m[(0x80000u + (off & 0x7ffffu)) / 4] = value;
    __asm__ volatile("dsb sy" ::: "memory");
}

void mhiChipPowerUp(volatile uint32_t *m) {
    gMhiWindow = 0xffffffffu;
    uint32_t v = mhiChipRead(m, 0x1e081b0u);
    for (unsigned i = 0; v != 0x111u && i < 5; ++i) {
        if (v == 0xffffffffu) IOSleep(5);
        mhiChipWrite(m, 0x1e081b0u, 0x111u);
        v = mhiChipRead(m, 0x1e081b0u);
    }
    v = mhiChipRead(m, 0x1e40304u); v |= 0x10u; mhiChipWrite(m, 0x1e40304u, v);
    IOSleep(5);
    mhiChipWrite(m, 0x1e08228u, 0xffffffffu);
    v = mhiChipRead(m, 0x1f8031cu); v &= ~0x4u; mhiChipWrite(m, 0x1f8031cu, v);
    mhiChipWrite(m, 0x360u, 0); mhiChipWrite(m, 0x368u, 0); mhiChipWrite(m, 0x394u, 0); mhiChipWrite(m, 0x39cu, 0);
    IOSleep(10);
    mhiChipWrite(m, 0x1f80504u, 0);
    IOSleep(10);
    (void)mhiChipRead(m, 0x1f8060cu);
    v = mhiChipRead(m, 0x3008u);
    mhiChipWrite(m, 0x3008u, v | 1u); (void)mhiChipRead(m, 0x3008u);
    IOSleep(10);
    mhiChipWrite(m, 0x3008u, v & ~1u); (void)mhiChipRead(m, 0x3008u);
    IOSleep(10);
    m[0x310c / 4] = 0x40000000u | (gMhiWindow == 0xffffffffu ? 0u : gMhiWindow);
    (void)m[0x310c / 4];
    m[0x38 / 4] = 2u; // MHICTRL reset
    __asm__ volatile("dsb sy" ::: "memory");
    IOSleep(10);
}

void mhiEndpointLinkSetup(volatile uint32_t *cfg, uint64_t sinkAddress) {
    uint8_t cap = (uint8_t)(cfg[0x34 / 4] & 0xffu);
    for (unsigned guard = 0; cap >= 0x40 && guard < 48; ++guard) {
        const uint32_t w = cfg[cap / 4];
        const uint8_t id = (uint8_t)w, next = (uint8_t)(w >> 8);
        if (id == 0x10) {
            cfg[(cap + 0x10) / 4] = cfg[(cap + 0x10) / 4] & ~3u; // disable ASPM
        } else if (id == 0x05) {
            const bool is64 = ((w >> 16) & 0x80u) != 0;
            cfg[(cap + 4) / 4] = (uint32_t)sinkAddress;
            if (is64) { cfg[(cap + 8) / 4] = (uint32_t)(sinkAddress >> 32); cfg[(cap + 0xc) / 4] = 0; }
            else cfg[(cap + 8) / 4] = 0;
            cfg[cap / 4] = (w & 0xffffu) | ((((w >> 16) & ~0x70u) | 0x20u | 1u) << 16);
        }
        cap = next;
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

void mhiProgramContexts(volatile uint32_t *m, MhiDma &c, uint64_t mapped) {
    constexpr uint32_t kCtx = 44, kChannels = 128, kEvents = 2, kCmdEl = 8, kEl = 16;
    const uint32_t evLen[kEvents] = {32 * kEl, 256 * kEl};
    uint8_t *va = c.va;
    gMhiCtxVa = va;
    const uint64_t pa = c.pa;
    const uint32_t chOff = 0, evOff = kChannels * kCtx, cmdOff = evOff + kEvents * kCtx;
    uint32_t cur = (cmdOff + kCtx + 4095u) & ~4095u;
    auto w32 = [&](uint32_t at, uint32_t v) { memcpy(va + at, &v, 4); };
    auto w64 = [&](uint32_t at, uint64_t v) { memcpy(va + at, &v, 8); };
    uint64_t evBase[kEvents];
    for (uint32_t i = 0; i < kEvents; ++i) {
        evBase[i] = pa + cur;
        const uint32_t at = evOff + i * kCtx;
        w32(at, i == 0 ? 0 : (1u << 16));
        w32(at + 4, 1u);
        w32(at + 8, i + 1u);
        w64(at + 12, evBase[i]);
        w64(at + 20, evLen[i]);
        w64(at + 28, evBase[i]);
        w64(at + 36, evBase[i] + evLen[i] - kEl);
        cur += evLen[i];
    }
    const uint64_t cmdBase = pa + cur;
    w64(cmdOff + 12, cmdBase);
    w64(cmdOff + 20, kCmdEl * kEl);
    w64(cmdOff + 28, cmdBase);
    w64(cmdOff + 36, cmdBase);
    __asm__ volatile("dsb sy" ::: "memory");
    mhiPut64(m, 0x58, pa + chOff);
    mhiPut64(m, 0x60, pa + evOff);
    mhiPut64(m, 0x68, pa + cmdOff);
    mhiPut64(m, 0x80, 0); mhiPut64(m, 0x88, 0xffffffffull);
    mhiPut64(m, 0x98, 0); mhiPut64(m, 0xa0, 0xffffffffull);
    m[0x10 / 4] = (m[0x10 / 4] & ~0xff000000u & ~0x00ff0000u) | (kEvents << 16);
    const uint32_t erdb = m[0x20 / 4];
    if (erdb + 8 * kEvents <= mapped) {
        for (uint32_t i = 0; i < kEvents; ++i) mhiPut64(m, erdb + 8 * i, evBase[i] + evLen[i] - kEl);
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

unsigned mhiEventAck(volatile uint32_t *m) {
    unsigned moved = 0;
    constexpr uint32_t kCtx = 44, kChannels = 128;
    const uint32_t erdb = m[0x20 / 4];
    static uint64_t acked[2] = {};
    for (unsigned r = 0; r < 2; ++r) {
        uint8_t *ctx = gMhiCtxVa + kChannels * kCtx + r * kCtx;
        uint64_t base, len, rp;
        memcpy(&base, ctx + 12, 8); memcpy(&len, ctx + 20, 8); memcpy(&rp, ctx + 28, 8);
        if (rp == acked[r] || rp < base || rp >= base + len) continue;
        acked[r] = rp;
        const uint64_t wp = (rp == base) ? (base + len - 16) : (rp - 16);
        memcpy(ctx + 36, &wp, 8);
        __asm__ volatile("dc civac, %0\n dsb sy" :: "r"(ctx + 36) : "memory");
        m[(erdb + 8 * r) / 4] = (uint32_t)wp;
        m[(erdb + 8 * r + 4) / 4] = (uint32_t)(wp >> 32);
        ++moved;
    }
    return moved;
}

void phase4MhiBoot(volatile uint32_t *m, uint64_t barBytes, volatile uint32_t *cfg, uint32_t bar0Val) {
    volatile uint32_t *st = native_sony_wifi_mhi;
    const uint64_t t0 = mach_absolute_time();
    auto elapsedMs = [&]() {
        uint64_t ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time() - t0, &ns);
        return (uint32_t)(ns / 1000000ull);
    };
    st[1] = (&native_ufs_extra_stream != nullptr) ? native_ufs_extra_stream : 0;
    st[2] = (&native_ufs_extra_iova != nullptr) ? native_ufs_extra_iova : 0;
    if (!(st[1] & 0x80000000u) || &native_ufs_extra_va == nullptr || !native_ufs_extra_va || native_ufs_extra_bytes < (7u << 20)) {
        st[0] = (uint32_t)-4; return;
    }
    static MhiDma seg[kMhiMaxSegs], table, ctx, sink;
    for (uint32_t i = 0; i < kMhiMaxSegs; ++i)
        if (!mhiDmaAlloc(seg[i], kMhiSegment)) { st[0] = (uint32_t)-3; return; }
    if (!mhiDmaAlloc(table, 4096) || !mhiDmaAlloc(ctx, 32 * 1024) || !mhiDmaAlloc(sink, 4096)) {
        st[0] = (uint32_t)-3; return;
    }
    st[0] = 1;
    // Wait up to 60s for Data addon NGPUADD2 to unpack amss.bin
    uint8_t *fwData = nullptr;
    size_t fwSize = 0;
    for (unsigned w = 0; w < 120; ++w) {
        if (!sony_wifi_firmware_read("amss.bin", &fwData, &fwSize) && fwData && fwSize > 0 && fwSize <= UINT32_MAX) break;
        IOSleep(500);
    }
    if (!fwData || !fwSize) { st[0] = (uint32_t)-1; return; }
    const uint32_t amssSize = (uint32_t)fwSize;
    const uint32_t segments = (amssSize + kMhiSegment - 1u) / kMhiSegment;
    st[3] = amssSize;
    st[4] = segments;
    if (segments > kMhiMaxSegs) { IOFreeData(fwData, fwSize); st[0] = (uint32_t)-2; return; }
    for (uint32_t done = 0; done < amssSize; done += kMhiSegment) {
        const uint32_t n = (amssSize - done < kMhiSegment) ? (amssSize - done) : kMhiSegment;
        memcpy(seg[done / kMhiSegment].va, fwData + done, n);
    }
    IOFreeData(fwData, fwSize);
    st[0] = 2;
    uint64_t addresses[kMhiMaxSegs];
    for (uint32_t i = 0; i < segments; ++i) addresses[i] = seg[i].pa;
    const uint32_t entries = mhi_bhie_table(reinterpret_cast<MhiBhieEntry *>(table.va), 4096 / sizeof(MhiBhieEntry), addresses, amssSize, kMhiSegment);
    if (!entries) { st[0] = (uint32_t)-3; return; }
    for (uint32_t off = 0; off < gMhiDmaUsed; off += 64)
        __asm__ volatile("dc civac, %0" :: "r"(native_ufs_extra_va + off) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");
    st[0] = 3;

    mhiChipPowerUp(m);
    mhiEndpointLinkSetup(cfg, sink.pa);
    MhiBarIo io = {m};
    MhiBoot boot = {};
    MhiIo mio = {mhiBarRead, mhiBarWrite, &io, (uint32_t)barBytes};
    if (mhi_boot_open(&boot, &mio)) { st[0] = (uint32_t)-5; return; }
    st[0] = 4;

    mhiProgramContexts(m, ctx, barBytes);
    for (uint32_t off = 0; off < gMhiDmaUsed; off += 64)
        __asm__ volatile("dc civac, %0" :: "r"(native_ufs_extra_va + off) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");

    uint32_t phase = mhi_boot_begin(&boot, 0, seg[0].pa, kMhiSbl < amssSize ? kMhiSbl : amssSize,
                                    table.pa, entries * (uint32_t)sizeof(MhiBhieEntry), 0x5eed);
    st[0] = 5;
    uint32_t last = phase, since = 0;
    for (unsigned i = 0; i < 6000 && phase != MhiDone && phase != MhiFailed; ++i) {
        if (phase == MhiNeedContexts) {
            mhiProgramContexts(m, ctx, barBytes);
            for (uint32_t off = 0; off < gMhiDmaUsed; off += 64)
                __asm__ volatile("dc civac, %0" :: "r"(native_ufs_extra_va + off) : "memory");
            __asm__ volatile("dsb sy" ::: "memory");
            {
                const uint32_t nbhi = m[0x28 / 4], nbhie = m[0x2c / 4];
                if (nbhi >= 0x100u && nbhi < 0x10000u && !(nbhi & 3u)) boot.bhi = nbhi;
                if (nbhie >= 0x100u && nbhie < 0x10000u && !(nbhie & 3u)) boot.bhie = nbhie;
            }
            m[0x38 / 4] = (m[0x38 / 4] & ~(0xffu << 8) & ~2u) | (2u << 8); // request M0
            __asm__ volatile("dsb sy" ::: "memory");
            for (unsigned w = 0; w < 40; ++w) {
                native_sony_wifi_diag[13] += mhiEventAck(m);
                if (((m[0x48 / 4] >> 8) & 0xffu) == 2u && w >= 10) break;
                IOSleep(5);
            }
            if (boot.bhi) { m[(boot.bhi + 0x08) / 4] = 0; __asm__ volatile("dsb sy" ::: "memory"); }
            st[0] = 6;
            phase = mhi_boot_contexts_done(&boot);
        } else {
            if ((i % 100u) == 0u && m[0x48 / 4] == 0xffffffffu) {
                if (cfg[0] == 0x110717cbu && ((cfg[0x10 / 4] & ~0xfu) != (bar0Val & ~0xfu) || (cfg[1] & 6u) != 6u)) {
                    cfg[0x10 / 4] = bar0Val; cfg[0x14 / 4] = 0;
                    cfg[1] = (cfg[1] & 0xffffu) | 0x6u;
                    __asm__ volatile("dsb sy" ::: "memory");
                }
            }
            phase = mhi_boot_step(&boot);
        }
        st[5] = boot.phase | (boot.error << 8) | (boot.failed_phase << 16);
        st[6] = boot.ee;
        st[7] = boot.state;
        if (phase != MhiNeedContexts && phase != MhiDone && phase != MhiFailed) native_sony_wifi_diag[13] += mhiEventAck(m);
        if (phase != last) { last = phase; since = 0; }
        else if (++since > 2000) { phase = mhi_boot_timeout(&boot); last = phase; since = 0; }
        IOSleep(5);
    }
    if (phase == MhiDone) st[0] = 7;
    st[5] = boot.phase | (boot.error << 8) | (boot.failed_phase << 16);
    st[6] = mhi_boot_ee(&boot);
    st[7] = mhi_boot_state(&boot);
    const uint32_t bhi = m[0x28 / 4], bhie = m[0x2c / 4];
    if (bhi && bhi < 0x20000u - 0x40u) {
        st[8] = m[(bhi + 0x2c) / 4];
        st[9] = m[(bhi + 0x30) / 4];
        st[10] = m[(bhi + 0x34) / 4];
        st[11] = m[(bhi + 0x38) / 4];
        st[12] = m[(bhi + 0x3c) / 4];
    }
    st[13] = m[0x48 / 4];
    st[14] = elapsedMs();
    if (bhie && bhie < 0x20000u - 0x48u) st[15] = m[(bhie + 0x44) / 4];
    volatile uint32_t *dg = native_sony_wifi_diag;
    dg[0] = bhi;
    dg[1] = bhie;
    if (bhie && bhie < 0x20000u - 0x48u) {
        dg[2] = m[(bhie + 0x2c) / 4];
        dg[3] = m[(bhie + 0x30) / 4];
        dg[4] = m[(bhie + 0x34) / 4];
        dg[5] = m[(bhie + 0x38) / 4];
        dg[6] = m[(bhie + 0x3c) / 4];
        dg[7] = m[(bhie + 0x44) / 4];
    }
    if (gMhiCtxVa) {
        for (unsigned r = 0; r < 2; ++r) {
            uint32_t rp = 0, wp = 0;
            memcpy(&rp, gMhiCtxVa + 128 * 44 + r * 44 + 28, 4);
            memcpy(&wp, gMhiCtxVa + 128 * 44 + r * 44 + 36, 4);
            dg[8 + 2 * r] = rp;
            dg[9 + 2 * r] = wp;
        }
    }
    dg[12] = m[0x20 / 4];
    if (&native_ufs_extra_fault != nullptr) {
        uint32_t fbuf[10] = {};
        if (native_ufs_extra_fault(fbuf)) {
            for (unsigned i = 0; i < 10; ++i) dg[14 + i] = fbuf[i];
        }
    }
}


// ---- Phase 5 (wifi=5): full Ath12kWifi stack (MHI + QRTR/QMI + m3.bin + board-2.bin + WMI + scan) ----
constexpr unsigned kNwArenaBlocks = 16384;
struct NwArena {
    uint8_t *va; uint64_t iova; size_t bytes;
    struct Block { uint32_t off, size; bool used; } *blocks;
    unsigned count; size_t used, peak; unsigned failures;
} gNwArena;

bool nwArenaInit() {
    if (&native_ufs_extra_va == nullptr || !native_ufs_extra_va || !native_ufs_extra_bytes) return false;
    if (!gNwArena.blocks) gNwArena.blocks = static_cast<NwArena::Block *>(IOMallocData(kNwArenaBlocks * sizeof(NwArena::Block)));
    if (!gNwArena.blocks) return false;
    gNwArena.va = native_ufs_extra_va;
    gNwArena.iova = native_ufs_extra_iova;
    gNwArena.bytes = native_ufs_extra_bytes;
    gNwArena.blocks[0] = {4096u, (uint32_t)(gNwArena.bytes - 4096u), false};
    gNwArena.count = 1;
    gNwArena.used = gNwArena.peak = 4096u;
    gNwArena.failures = 0;
    bzero(gNwArena.va, gNwArena.bytes);
    return true;
}

void *nwArenaAlloc(size_t n, uint64_t *bus) {
    n = (n + 63u) & ~(size_t)63u;
    if (n >= 4096u) n = (n + 4095u) & ~(size_t)4095u;
    uint32_t align = 64u;
    if (n >= 4096u) { align = 4096u; while (align < n) align <<= 1; }
    for (unsigned i = 0; i < gNwArena.count; ++i) {
        NwArena::Block &b = gNwArena.blocks[i];
        if (b.used) continue;
        const uint32_t start = (b.off + align - 1u) & ~(align - 1u), pad = start - b.off;
        if (b.size < pad + n) continue;
        const bool tail = b.size > pad + n;
        const unsigned extra = (pad ? 1u : 0u) + (tail ? 1u : 0u);
        if (gNwArena.count + extra > kNwArenaBlocks) continue;
        const NwArena::Block whole = b;
        memmove(&gNwArena.blocks[i + extra], &gNwArena.blocks[i], (gNwArena.count - i) * sizeof(NwArena::Block));
        gNwArena.count += extra;
        unsigned at = i;
        if (pad) { gNwArena.blocks[at] = {whole.off, pad, false}; ++at; }
        gNwArena.blocks[at] = {start, (uint32_t)n, true};
        if (tail) gNwArena.blocks[at + 1] = {start + (uint32_t)n, whole.size - pad - (uint32_t)n, false};
        uint8_t *ptr = gNwArena.va + start;
        gNwArena.used += n;
        if (gNwArena.used > gNwArena.peak) gNwArena.peak = gNwArena.used;
        bzero(ptr, n);
        if (bus) *bus = gNwArena.iova + start;
        return ptr;
    }
    ++gNwArena.failures;
    return nullptr;
}

void nwArenaFree(size_t, void *p, uint64_t) {
    if (!p || (uint8_t *)p < gNwArena.va || (uint8_t *)p >= gNwArena.va + gNwArena.bytes) return;
    const uint32_t off = (uint32_t)((uint8_t *)p - gNwArena.va);
    for (unsigned i = 0; i < gNwArena.count; ++i) {
        if (gNwArena.blocks[i].off != off || !gNwArena.blocks[i].used) continue;
        gNwArena.used -= gNwArena.blocks[i].size;
        gNwArena.blocks[i].used = false;
        if (i + 1 < gNwArena.count && !gNwArena.blocks[i + 1].used) {
            gNwArena.blocks[i].size += gNwArena.blocks[i + 1].size;
            memmove(&gNwArena.blocks[i + 1], &gNwArena.blocks[i + 2], (gNwArena.count - i - 2) * sizeof(NwArena::Block));
            --gNwArena.count;
        }
        if (i > 0 && !gNwArena.blocks[i - 1].used) {
            gNwArena.blocks[i - 1].size += gNwArena.blocks[i].size;
            memmove(&gNwArena.blocks[i], &gNwArena.blocks[i + 1], (gNwArena.count - i - 1) * sizeof(NwArena::Block));
            --gNwArena.count;
        }
        return;
    }
}

uint64_t nwDmaMap(void *p, size_t, int) {
    if ((uint8_t *)p < gNwArena.va || (uint8_t *)p >= gNwArena.va + gNwArena.bytes) return 0;
    return gNwArena.iova + ((uint8_t *)p - gNwArena.va);
}
void nwDmaSync(uint64_t, size_t, int) { __asm__ volatile("dsb sy" ::: "memory"); }
void *nwAlloc(size_t n) {
    uint8_t *p = static_cast<uint8_t *>(IOMallocData(n + 16));
    if (!p) return nullptr;
    *reinterpret_cast<size_t *>(p) = n + 16;
    return p + 16;
}
void nwFree(void *q) {
    if (!q) return;
    uint8_t *p = static_cast<uint8_t *>(q) - 16;
    IOFreeData(p, *reinterpret_cast<size_t *>(p));
}
uint64_t nwNowNs() { uint64_t ns = 0; absolutetime_to_nanoseconds(mach_absolute_time(), &ns); return ns; }
uint64_t nwBootNs() { uint64_t ns = 0; absolutetime_to_nanoseconds(mach_continuous_time(), &ns); return ns; }
uint64_t nwNowMs() { return nwNowNs() / 1000000ull; }
void nwSleepMs(unsigned int ms) { IOSleep(ms); }
void nwBusyDelayUs(unsigned int us) { IODelay(us); }
void nwHalt() { for (;;) IOSleep(1000); }
void nwPoll() { nw_wifi_irq_mode(0); nw_wifi_poll(); }

bool nwHasSub(const char *s, const char *w) {
    for (; *s; ++s) { size_t k = 0; while (w[k] && s[k] == w[k]) ++k; if (!w[k]) return true; }
    return false;
}
void nwLog(int level, const char *line) {
    if (!line || !line[0]) return;
    if (nwHasSub(line, "chan scan list") || nwHasSub(line, "mac channel [")) return;
    if (level >= 7 && (nwHasSub(line, "htc rx completion") || nwHasSub(line, "rx ce pipe") ||
                       nwHasSub(line, "ext irq:") || nwHasSub(line, "event mgmt rx") ||
                       nwHasSub(line, "mgmt rx event") || nwHasSub(line, "chan info vdev_id"))) return;
    const uint32_t idx = __atomic_fetch_add(&native_sony_wifi_log_n, 1u, __ATOMIC_RELAXED) & 15u;
    snprintf(native_sony_wifi_log[idx], sizeof(native_sony_wifi_log[idx]), "[L%d] %s", level, line);
    static const char *const kPeriodic[] = {"en0 address", "tx src", "in arp", "out arp", "input stalls", "rx no buffer", "rx batches",
                                            "batch 1:", "buffers live", "buffers clones", "dma pool", "rx bulk", "rx reo", "rx rings"};
    for (const char *k : kPeriodic) if (nwHasSub(line, k)) return;
    uint64_t ms = 0; absolutetime_to_nanoseconds(mach_continuous_time(), &ms); ms /= 1000000ull;
    const uint32_t ev = __atomic_fetch_add(&native_sony_wifi_ev_n, 1u, __ATOMIC_RELAXED) & 63u;
    snprintf(native_sony_wifi_ev[ev], sizeof(native_sony_wifi_ev[ev]), "%llu.%03llu L%d %s", ms / 1000ull, ms % 1000ull, level, line);
}

struct NwFwSlot { char name[24]; uint8_t *data; size_t size; bool tried; } gNwFw[8];
int nwFwGet(const char *path, const uint8_t **data, size_t *size) {
    const char *base = path;
    for (const char *c = path; *c; ++c) if (*c == '/') base = c + 1;
    if (!strcmp(base, "wlan_mac.bin")) {
        static const char kMacTxt[] = "address=02534f4e5901\n";
        *data = reinterpret_cast<const uint8_t *>(kMacTxt);
        *size = sizeof(kMacTxt) - 1;
        return 0;
    }
    NwFwSlot *slot = nullptr;
    for (auto &f : gNwFw) { if (f.tried && !strncmp(f.name, base, 24)) { slot = &f; break; } }
    if (!slot) for (auto &f : gNwFw) if (!f.tried) { slot = &f; strlcpy(f.name, base, sizeof(f.name)); f.tried = true; break; }
    if (!slot) return -1;
    if (!slot->data && slot->size == 0) {
        if (sony_wifi_firmware_read(base, &slot->data, &slot->size)) return -1;
        char msg[80];
        snprintf(msg, sizeof(msg), "fw loaded %s (%zu bytes)", base, slot->size);
        nwLog(6, msg);
    }
    if (!slot->data) return -1;
    *data = slot->data; *size = slot->size;
    return 0;
}

volatile uint32_t *gNwCfg = nullptr;
uint32_t gNwPcieCap = 0, gNwMsiCap = 0;
int nwCfgRead(int off, int size, uint32_t *v) {
    uint32_t o = (uint32_t)off;
    if (o & 0x80000000u) o = gNwPcieCap + (o & 0x7fffffffu);
    const uint32_t w = gNwCfg[(o & ~3u) / 4];
    *v = (size == 4) ? w : (size == 2) ? ((w >> ((o & 2u) * 8u)) & 0xffffu) : ((w >> ((o & 3u) * 8u)) & 0xffu);
    return 0;
}
int nwCfgWrite(int off, int size, uint32_t v) {
    uint32_t o = (uint32_t)off;
    if (o & 0x80000000u) o = gNwPcieCap + (o & 0x7fffffffu);
    if (size == 4) { gNwCfg[o / 4] = v; __asm__ volatile("dsb sy" ::: "memory"); return 0; }
    const unsigned shift = ((size == 2) ? (o & 2u) : (o & 3u)) * 8u;
    const uint32_t mask = ((size == 2) ? 0xffffu : 0xffu) << shift;
    gNwCfg[(o & ~3u) / 4] = (gNwCfg[(o & ~3u) / 4] & ~mask) | ((v << shift) & mask);
    __asm__ volatile("dsb sy" ::: "memory");
    return 0;
}
int nwMsiTarget(uint32_t *lo, uint32_t *hi, uint32_t *data) {
    *lo = (uint32_t)gNwArena.iova;
    *hi = (uint32_t)(gNwArena.iova >> 32);
    *data = 0;
    return 0;
}

// ---- Run 76: PF_SYSTEM org.unixnu.wifi.control + WifiNet (en0) + publishMac ----
struct PdxControlClient { uint64_t session; uint32_t unit; };
kern_ctl_ref gPdxCtlRef = nullptr;
IOLock *gPdxCtlLock = nullptr;
PdxControlClient *gPdxCtlClient = nullptr;
volatile uint32_t gPdxWifiWake = 0;

errno_t pdxCtlErr(int st) {
    switch (st) {
        case NW_CONTROL_OK: return 0;
        case NW_CONTROL_INVALID: return EINVAL;
        case NW_CONTROL_BUSY: return EWOULDBLOCK;
        case NW_CONTROL_NOT_READY: return ENXIO;
        case NW_CONTROL_AUTH_FAILED: return EACCES;
        case NW_CONTROL_TIMED_OUT: return ETIMEDOUT;
        case NW_CONTROL_UNSUPPORTED: return EOPNOTSUPP;
        case NW_CONTROL_NO_MEMORY: return ENOBUFS;
        case NW_CONTROL_NOT_FOUND: return ENOENT;
        case NW_CONTROL_STALE: return ESTALE;
        default: return EIO;
    }
}
errno_t pdxCtlConnect(kern_ctl_ref, sockaddr_ctl *addr, void **info) {
    auto *owner = static_cast<PdxControlClient *>(IOMallocData(sizeof(PdxControlClient)));
    if (!owner) return ENOMEM;
    const int st = nw_wifi_control_attach(&owner->session);
    if (st) { IOFreeData(owner, sizeof(*owner)); return pdxCtlErr(st); }
    owner->unit = addr->sc_unit;
    IOLockLock(gPdxCtlLock); gPdxCtlClient = owner; IOLockUnlock(gPdxCtlLock);
    *info = owner;
    nwLog(6, "wifi-ctl: userspace client connected");
    return 0;
}
errno_t pdxCtlDisconnect(kern_ctl_ref, uint32_t, void *info) {
    if (!info) return 0;
    auto *owner = static_cast<PdxControlClient *>(info);
    nw_wifi_control_detach(owner->session);
    IOLockLock(gPdxCtlLock); if (gPdxCtlClient == owner) gPdxCtlClient = nullptr; IOLockUnlock(gPdxCtlLock);
    IOFreeData(owner, sizeof(*owner));
    return 0;
}
int pdxCtlReadMbuf(void *src, void *dst, size_t len) {
    return mbuf_copydata(static_cast<mbuf_t>(src), 0, len, dst);
}
errno_t pdxCtlReceive(kern_ctl_ref, uint32_t, void *info, mbuf_t pkt, int) {
    auto *owner = static_cast<PdxControlClient *>(info);
    const int st = nw_wifi_control_receive(owner->session, mbuf_pkthdr_len(pkt), pdxCtlReadMbuf, pkt);
    mbuf_freem(pkt);
    return pdxCtlErr(st);
}
void pdxCtlRcvd(kern_ctl_ref, uint32_t, void *info, int) {
    nw_wifi_control_writable(static_cast<PdxControlClient *>(info)->session);
}
errno_t pdxCtlGetOpt(kern_ctl_ref, uint32_t, void *info, int opt, void *bytes, size_t *len) {
    if (opt != NW_CONTROL_GET_SESSION) return ENOPROTOOPT;
    if (!len) return EINVAL;
    if (!bytes || *len < sizeof(uint64_t)) { *len = sizeof(uint64_t); return EMSGSIZE; }
    const uint64_t sess = static_cast<PdxControlClient *>(info)->session;
    memcpy(bytes, &sess, sizeof(sess)); *len = sizeof(sess);
    return 0;
}
int pdxCtlSend(void *, uint64_t sess, const void *bytes, size_t len) {
    IOLockLock(gPdxCtlLock);
    const bool active = gPdxCtlClient && gPdxCtlClient->session == sess;
    const uint32_t unit = active ? gPdxCtlClient->unit : 0;
    IOLockUnlock(gPdxCtlLock);
    if (!active) return NW_CONTROL_SEND_CLOSED;
    const errno_t res = ctl_enqueuedata(gPdxCtlRef, unit, const_cast<void *>(bytes), len, CTL_DATA_EOR);
    if (!res) return NW_CONTROL_SEND_OK;
    if (res == ENOBUFS || res == EWOULDBLOCK) return NW_CONTROL_SEND_AGAIN;
    return NW_CONTROL_SEND_CLOSED;
}
// The flag is set before the wakeup and read after assert_wait, so a request between two passes is never lost.
void pdxWifiKick() { if (!__atomic_exchange_n(&gPdxWifiWake, 1u, __ATOMIC_ACQ_REL)) thread_wakeup((event_t)&gPdxWifiWake); }
void pdxCtlWake(void *) { pdxWifiKick(); }

int pdxControlStart() {
    if (gPdxCtlRef) return 0;
    if (!gPdxCtlLock) gPdxCtlLock = IOLockAlloc();
    if (!gPdxCtlLock) return ENOMEM;
    kern_ctl_reg reg = {};
    snprintf(reg.ctl_name, sizeof(reg.ctl_name), "%s", NW_CONTROL_NAME);
    reg.ctl_flags = CTL_FLAG_PRIVILEGED | CTL_FLAG_REG_EXTENDED;
    reg.ctl_sendsize = 256 * 1024;
    reg.ctl_recvsize = 512 * 1024;
    reg.ctl_connect = pdxCtlConnect;
    reg.ctl_disconnect = pdxCtlDisconnect;
    reg.ctl_send = pdxCtlReceive;
    reg.ctl_getopt = pdxCtlGetOpt;
    reg.ctl_rcvd = pdxCtlRcvd;
    const errno_t res = ctl_register(&reg, &gPdxCtlRef);
    if (res) return res;
    const struct nw_control_transport transport = {nullptr, pdxCtlSend, pdxCtlWake};
    const int st = nw_wifi_control_transport_set(&transport);
    if (st) { ctl_deregister(gPdxCtlRef); gPdxCtlRef = nullptr; return pdxCtlErr(st); }
    return 0;
}

void pdxPublishMac(const uint8_t m[6]) {
    if (IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane)) {
        if (!chosen->getProperty("mac-address-wifi0")) chosen->setProperty("mac-address-wifi0", const_cast<uint8_t *>(m), 6u);
        chosen->release();
    }
    if (IORegistryEntry *wlan = IORegistryEntry::fromPath("/arm-io/wlan", gIODTPlane)) {
        if (!wlan->getProperty("local-mac-address")) wlan->setProperty("local-mac-address", const_cast<uint8_t *>(m), 6u);
        wlan->release();
    }
}

void pdxNetStart() {
    struct nw_wifi_status status = {};
    nw_wifi_status_get(&status);
    pdxPublishMac(status.mac);
    native_sony_wifi_net[1] = 1;
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) { native_sony_wifi_net[1] = (uint32_t)-1; nwLog(3, "wifi-net: preModLoad failed"); return; }
    native_wifi_net_static_init();
    const OSReturn r = OSMetaClass::postModLoad(handle);
    if (r) { native_sony_wifi_net[1] = (uint32_t)-2; nwLog(3, "wifi-net: postModLoad failed"); return; }
    native_sony_wifi_net[1] = 2;
    sheng_wifi_net_start(status.mac);
    native_sony_wifi_net[1] = 3;
}
} // namespace

extern "C" void native_wifi_logf(int level, const char *fmt, ...) {
    char line[150];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    nwLog(level, line);
}
extern "C" int sheng_wifi_file(const char *name, const uint8_t **data, size_t *size) {
    return nwFwGet(name, data, size);
}
extern "C" void sheng_wifi_wake(void) { pdxWifiKick(); }

namespace {

struct WifiPort {
    volatile uint32_t *rc, *ep;
    unsigned cap;
    bool rootUp() const {
        const unsigned st = rc[kPortDebug1 / 4];
        return st != ~0u && (st & 16u) && !(st & (1u << 29));
    }
    bool live() const {
        return rootUp() && cap >= 0x40 && cap <= 0xec && !(cap & 3u) && ep[0] == 0x110717cbu;
    }
    bool capable() const {
        if (!live()) return false;
        const unsigned a = rc[(kLinkControl - 4)/4], b = ep[(cap + 12)/4], dev = ep[(cap + 4)/4];
        const unsigned latency = (dev >> 9) & 7;
        return a != ~0u && b != ~0u && dev != ~0u && (a & b & (1u << 11)) &&
            ((a >> 15) & 7) <= latency && ((b >> 15) & 7) <= latency;
    }
    unsigned mode() const { return nw_wifi_pm_sample(0); }
    bool quiet() const { return nw_wifi_pm_sample(1) == 4; }
    void wake() const { (void)nw_wifi_pm_sample(2); }
    bool match(unsigned a, unsigned b) const {
        return live() && (rc[kLinkControl/4] & 3) == a && (ep[(cap+16)/4] & 3) == b;
    }
    static bool put(volatile uint32_t *p, unsigned bits) {
        unsigned w = *p;
        if (w == ~0u) return false;
        // Upper half is Link Status (including W1C bits), never echo it.
        *p = (w & 0xfffcu) | bits;
        __asm__ volatile("dsb sy" ::: "memory");
        return (*p & 3) == bits;
    }
    bool enable() const {
        return live() && put(ep+(cap+16)/4, 2) && live() &&
               put(rc+kLinkControl/4, 2) && match(2, 2);
    }
    bool restore(unsigned a, unsigned b) const {
        return put(rc+kLinkControl/4, a) && live() && put(ep+(cap+16)/4, b) && match(a, b);
    }
};

void phase5Ath12kStack(volatile uint32_t *root, volatile uint32_t *m, uint64_t barBytes, volatile uint32_t *cfg) {
    volatile uint32_t *st = native_sony_wifi_nw;
    st[0] = 10;
    if (&native_ufs_extra_stream == nullptr || !(native_ufs_extra_stream & 0x80000000u) || !nwArenaInit()) {
        st[0] = 0x80000004u; return;
    }
    gNwCfg = cfg;
    uint8_t cap = (uint8_t)(cfg[0x34 / 4] & 0xffu);
    for (unsigned guard = 0; cap >= 0x40 && guard < 48; ++guard) {
        const uint32_t w = cfg[cap / 4];
        if ((uint8_t)w == 0x10) gNwPcieCap = cap;
        if ((uint8_t)w == 0x05) gNwMsiCap = cap;
        cap = (uint8_t)(w >> 8);
    }
    if (!gNwPcieCap || !gNwMsiCap) { st[0] = 0x80000005u; return; }
    st[0] = 15;
    // Wait up to 60s for NGPUADD2 Data firmware to be unpacked
    const uint8_t *amss = nullptr;
    size_t amssSz = 0;
    for (unsigned w = 0; w < 120; ++w) {
        if (!nwFwGet("amss.bin", &amss, &amssSz) && amss && amssSz) break;
        IOSleep(500);
    }
    if (!amss || !amssSz) { st[0] = 0x80000001u; return; }
    st[0] = 20;

    struct lx_platform plat = {};
    plat.now_ms = nwNowMs;
    plat.sleep_ms = nwSleepMs;
    plat.poll = nwPoll;
    plat.log = nwLog;
    plat.halt = nwHalt;
    plat.alloc = nwAlloc;
    plat.free = nwFree;
    plat.dma_alloc = nwArenaAlloc;
    plat.dma_free = nwArenaFree;
    plat.dma_map = nwDmaMap;
    plat.dma_sync = nwDmaSync;
    plat.fw_get = nwFwGet;
    plat.now_ns = nwNowNs;
    plat.boottime_ns = nwBootNs;
    plat.busy_delay_us = nwBusyDelayUs;

    struct nw_board board = {};
    board.bar = const_cast<uint32_t *>(m);
    board.bar_len = (size_t)barBytes;
    board.device_id = (uint16_t)(cfg[0] >> 16);
    board.msi_cap = (uint16_t)gNwMsiCap;
    board.irq_base = 1000;
    board.cfg_read = nwCfgRead;
    board.cfg_write = nwCfgWrite;
    board.msi_target = nwMsiTarget;
    board.map_phys = nullptr;
    board.diagnostics = 0;

    nw_wifi_set_platform(&plat);
    const int ctlRc = pdxControlStart();
    native_sony_wifi_net[0] = ctlRc ? (0x80000000u | ((uint32_t)ctlRc & 0xffffu)) : 0x100u;
    if (ctlRc) {
        char msg[80]; snprintf(msg, sizeof(msg), "wifi-ctl: ctl_register failed rc=%d", ctlRc); nwLog(3, msg);
    } else {
        nwLog(6, "wifi-ctl: org.unixnu.wifi.control registered");
    }
    const int rc = nw_wifi_start(&plat, &board);
    st[0] = rc ? (0x80000000u | ((uint32_t)(-rc) & 0xffffu)) : 21u;
    nw_wifi_irq_mode(0);
    if (rc) {
        st[1] = nw_wifi_stats.stage;
        st[7] = (uint32_t)nw_wifi_stats.last_err;
        return;
    }

    WifiPort port{root, cfg, gNwPcieCap};
    WifiL1 gate{};
    bool netDone = false;
    uint64_t sliceStarted = nwNowNs(), lastBusy = sliceStarted;
    for (uint64_t n = 0;; ++n) {
        pdxIdleNote(PdxIdleWifi);
        __atomic_store_n(&gPdxWifiWake, 0u, __ATOMIC_RELEASE);
        const bool want = __atomic_load_n(&wifiRequested, __ATOMIC_ACQUIRE) != 0;
        if (gate.armed || gate.deadline || gate.state || want) {
            gate.tick(port, want, false, nwBootNs());
            __atomic_store_n(&wifiState, gate.state | (gate.good << 8), __ATOMIC_RELEASE);
        }
        const int busy = nw_wifi_step();
        if (busy && want) gate.tick(port, want, true, nwBootNs());
        if (!netDone && nw_wifi_stats.stage >= 4) {
            netDone = true;
            pdxNetStart();
        }
        if ((n & 63u) == 0u) {
            st[1] = nw_wifi_stats.stage;
            st[2] = nw_wifi_stats.scans;
            st[3] = nw_wifi_stats.bss_seen;
            const int bc = nw_wifi_bss_count();
            st[4] = (uint32_t)(bc > 0 ? bc : 0);
            st[5] = nw_wifi_stats.beacons;
            st[6] = nw_wifi_stats.frames;
            st[7] = (uint32_t)nw_wifi_stats.last_err;
            st[11] = ((uint32_t)(gNwArena.peak >> 10) & 0xffffffu) | ((gNwArena.failures & 0xffu) << 24);
            struct nw_wifi_status ws = {};
            nw_wifi_status_get(&ws);
            st[8] = ws.channels;
            st[9] = (uint32_t)ws.mac[0] | ((uint32_t)ws.mac[1] << 8) | ((uint32_t)ws.mac[2] << 16) | ((uint32_t)ws.mac[3] << 24);
            st[10] = (uint32_t)ws.mac[4] | ((uint32_t)ws.mac[5] << 8) | ((ws.state & 0xffffu) << 16);
            struct nw_control_stats cs = {};
            nw_wifi_control_stats_get(&cs);
            native_sony_wifi_link[0] = ws.state; native_sony_wifi_link[1] = (uint32_t)ws.result; native_sony_wifi_link[2] = ws.freq_mhz;
            native_sony_wifi_link[3] = (uint32_t)(int32_t)ws.signal_dbm; native_sony_wifi_link[4] = ws.tx_rate_100kbps;
            { const unsigned l = ws.ssid_len < 32 ? ws.ssid_len : 32; memcpy(native_sony_wifi_link_ssid, ws.ssid, l); native_sony_wifi_link_ssid[l] = 0; }
            static uint32_t lastLinkState = 0;
            static uint32_t lastLinkFreq = 0;
            if (ws.state == NW_STA_UP) {
                const bool freshUp = (lastLinkState != NW_STA_UP) || (lastLinkFreq != ws.freq_mhz);
                if (freshUp || (n & 1023u) == 0u) {   // NM-R81: refresh cached peer rate/RSSI promptly on join/switch and ~1 Hz
                    nw_wifi_link_state(native_sony_wifi_link_text, sizeof(native_sony_wifi_link_text));
                    native_sony_wifi_link[5]++;
                    lastLinkState = ws.state;
                    lastLinkFreq = ws.freq_mhz;
                }
            } else {
                lastLinkState = ws.state;
                lastLinkFreq = 0;
            }
            native_sony_wifi_net[2] = (uint32_t)cs.connections;
            native_sony_wifi_net[3] = (cs.last_operation & 0xffffu) | ((cs.last_status & 0xffffu) << 16);
        }
        if (busy) lastBusy = nwNowNs();
        if (!busy) {
            if (!native_idle_enable) {
                IOSleep(1);
            } else {
                unsigned ms = 1;
                if (netDone && !gate.armed && !gate.deadline) {
                    struct nw_wifi_status now = {};
                    nw_wifi_status_get(&now);
                    const PdxWifiPhase phase = now.state == NW_STA_OFF ? PdxWifiOff :
                        now.state == NW_STA_UP || now.state == NW_STA_IDLE ? PdxWifiStable : PdxWifiMoving;
                    ms = pdx_wifi_pace_ms(true, pdxIdleDark(), phase, (nwNowNs() - lastBusy) / 1000000ull);
                    if (ms > 1) {   // never sleep past a driver timer; polling mode itself caps the answer at 1 ms
                        nw_wifi_irq_mode(1);
                        ms = nw_wifi_wait_ms(ms);
                        nw_wifi_irq_mode(0);
                        if (!ms) ms = 1;
                    }
                }
                assert_wait_timeout((event_t)&gPdxWifiWake, THREAD_UNINT, ms, 1000 * NSEC_PER_USEC);
                if (__atomic_load_n(&gPdxWifiWake, __ATOMIC_ACQUIRE)) (void)clear_wait(current_thread(), THREAD_AWAKENED);
                else if (thread_block(THREAD_CONTINUE_NULL) == THREAD_AWAKENED)
                    native_idle_stat[PdxIdleWifi][3] = native_idle_stat[PdxIdleWifi][3] + 1;
            }
            sliceStarted = nwNowNs();
        } else if (nwNowNs() - sliceStarted >= 2000000ull) {
            thread_yield_to_preemption();
            sliceStarted = nwNowNs();
        }
    }
}

volatile uint32_t *diagRoot;
void phase3EndpointProbe(volatile uint32_t *a, volatile uint32_t *c, volatile uint32_t *d, unsigned mode) {
    diagRoot = d;
    volatile uint32_t *ep = native_sony_wifi_ep;
    // Outbound iATU region 1: MEM (CPU kMemBase -> PCI kMemBase)
    volatile uint32_t *r1 = a + 0x200 / 4;
    r1[0x08 / 4] = (uint32_t)kMemBase;
    r1[0x0c / 4] = (uint32_t)(kMemBase >> 32);
    r1[0x10 / 4] = (uint32_t)(kMemBase + kMemSize - 1);
    r1[0x20 / 4] = (uint32_t)((kMemBase + kMemSize - 1) >> 32);
    r1[0x14 / 4] = (uint32_t)kMemBase;
    r1[0x18 / 4] = (uint32_t)(kMemBase >> 32);
    r1[0x00 / 4] = 0x0;
    r1[0x04 / 4] = 1u << 31;
    __asm__ volatile("dsb sy" ::: "memory");
    for (unsigned i = 0; i < 5 && !(r1[0x04 / 4] & (1u << 31)); ++i) IODelay(10);
    // Root Port Type 1 header memory base & limit
    d[0x20 / 4] = (uint32_t)(((kMemBase + kMemSize - 1) & 0xfff00000u) | ((kMemBase >> 16) & 0xfff0u));
    ep[4] = d[0x20 / 4];
    ep[0] = 1;
    // Endpoint BAR0 sizing & assignment
    const uint32_t saved = c[0x10 / 4];
    c[0x10 / 4] = 0xffffffffu;
    const uint32_t mask = c[0x10 / 4];
    c[0x10 / 4] = saved;
    ep[1] = mask;
    const uint32_t size = ~(mask & ~0xfu) + 1u;
    if (!(mask & ~0xfu) || !size || size > kMemSize) return;
    const uint32_t address = (uint32_t)((kMemBase + size - 1) & ~uint64_t(size - 1));
    c[0x10 / 4] = address | (mask & 0xfu);
    if ((mask & 6u) == 4u) c[0x14 / 4] = 0;
    c[0x04 / 4] = (c[0x04 / 4] & 0xffffu) | 0x6u;
    __asm__ volatile("dsb sy" ::: "memory");
    ep[2] = c[0x10 / 4];
    ep[3] = c[0x04 / 4];
    ep[0] = 2;
    Window bar = {};
    if (!mapWin(bar, address, size < 0x200000u ? size : 0x200000u)) return;
    volatile uint32_t *m = bar.va;
    static const uint32_t regs[7] = {0x00, 0x08, 0x10, 0x28, 0x2c, 0x38, 0x48};
    for (unsigned i = 0; i < 7; ++i) ep[5 + i] = m[regs[i] / 4];
    ep[0] = 3;
    const uint32_t bhi = m[0x28 / 4];
    if (bhi && bhi < 0x20000u - 0x40u) {
        ep[12] = m[bhi / 4 + 1] | (m[bhi / 4] << 16);
        ep[13] = m[(bhi + 0x28) / 4];
        ep[14] = m[(bhi + 0x2c) / 4];
        ep[15] = m[(bhi + 0x30) / 4];
        ep[0] = 4;
        if (mode >= 5) phase5Ath12kStack(d, m, size < 0x200000u ? size : 0x200000u, c);
        else if (mode >= 4) phase4MhiBoot(m, size < 0x20000u ? size : 0x20000u, c, address | (mask & 0xfu));
    }
    relWin(bar);
}

void phase2BringUp(Window &gcc, Window &tlmm, const uint8_t *db, unsigned mode) {
    volatile uint32_t *g = gcc.va, *t = tlmm.va;
    enableSleepClock();
    const int rrc = voteRails(db);
    if (rrc) {
        native_sony_wifi_stats[19] = (uint32_t)(rrc & 0xffff) << 16;
        native_sony_wifi_stats[0] = (uint32_t)-9;
        return;
    }
    IOSleep(25);
    setPin(t, kPerst, 1u | (1u << 9), 0);
    setPin(t, kClkReq, 3u | (1u << 2), -1);
    setPin(t, kWlanEn, 1u | (3u << 6) | (1u << 9), 0);
    IOSleep(150);
    setPin(t, kWlanEn, 1u | (3u << 6) | (1u << 9), 1);
    IOSleep(60);
    native_sony_wifi_stats[6] = readGpios(t);
    native_sony_wifi_stats[0] = 10;

    g[kCollapse / 4] &= ~((1u << 0) | (1u << 3));
    __asm__ volatile("dsb sy" ::: "memory");
    for (unsigned i = 0; i < 100; ++i) {
        if ((g[kGdsc / 4] & (1u << 31)) && (g[kPhyGdsc / 4] & (1u << 31))) break;
        IODelay(10);
    }
    native_sony_wifi_stats[3] = g[kGdsc / 4];
    native_sony_wifi_stats[4] = g[kPhyGdsc / 4];
    if (!(g[kGdsc / 4] & (1u << 31)) || !(g[kPhyGdsc / 4] & (1u << 31))) {
        native_sony_wifi_stats[0] = (uint32_t)-11; return;
    }
    native_sony_wifi_stats[0] = 11;

    g[(kAuxRcg + 4) / 4] = 0; g[kAuxRcg / 4] |= 1u;
    g[(kRchngRcg + 4) / 4] = (6u << 8) | 5u; g[kRchngRcg / 4] |= 1u;
    waitClear(&g[kAuxRcg / 4], 1u, 100);
    waitClear(&g[kRchngRcg / 4], 1u, 100);
    g[kPipeMux / 4] = (g[kPipeMux / 4] & ~3u) | 2u;
    g[kVote8 / 4] |= kVote8Bits;
    g[kVote0 / 4] |= kVote0Bits;
    Window clkref = {};
    if (!mapWin(clkref, kTcsrClkref, 0x1000)) { native_sony_wifi_stats[0] = (uint32_t)-12; return; }
    clkref.va[0x100 / 4] |= 1u;
    __asm__ volatile("dsb sy" ::: "memory");
    relWin(clkref);
    IODelay(200);
    uint32_t off = 0;
    for (unsigned i = 0; i < sizeof(kBranches) / sizeof(kBranches[0]); ++i)
        if (g[kBranches[i] / 4] & (1u << 31)) off |= 1u << i;
    native_sony_wifi_stats[5] = off;
    if (off & ~(1u << 4)) { native_sony_wifi_stats[0] = (uint32_t)-12; return; }
    pulseReset(g, kPcieBcr);
    pulseReset(g, kPhyBcr);
    native_sony_wifi_stats[0] = 12;

    Window parf = {}, dbi = {}, phy = {};
    if (!mapWin(parf, kParf, 0x3000) || !mapWin(dbi, kDbi, 0x1000)) {
        relWin(dbi); relWin(parf); native_sony_wifi_stats[0] = (uint32_t)-13; return;
    }
    volatile uint32_t *f = parf.va, *d = dbi.va;
    f[kParfDeviceType / 4] = 4u;
    f[kParfPhyCtrl / 4] &= ~1u;
    f[kParfDbiBase / 4] = (uint32_t)kDbi;
    f[kParfDbiBaseHi / 4] = (uint32_t)(kDbi >> 32);
    f[kParfAtuBase / 4] = (uint32_t)kAtu;
    f[kParfAtuBaseHi / 4] = (uint32_t)(kAtu >> 32);
    f[kParfSlvSpace / 4] = 0;
    f[kParfSlvSpaceHi / 4] = kSlvSpaceBytes;
    f[kParfSysCtrl / 4] &= ~(1u << 29);
    f[kParfMhiClockReset / 4] |= 1u << 4;
    f[kParfPmCtrl / 4] &= ~(1u << 5);
    f[kParfAxiHalt / 4] |= 1u << 31;
    native_sony_wifi_stats[0] = 13;

    if (!mapWin(phy, kPhy, 0x2000)) { relWin(dbi); relWin(parf); native_sony_wifi_stats[0] = (uint32_t)-14; return; }
    volatile uint32_t *p = phy.va;
    using namespace wifi_phy;
    p[kPowerDownControl / 4] |= 3u;
    for (const Init &e : kSerdes) p[e.offset / 4] = e.value;
    for (const Init &e : kTx) { p[e.offset / 4] = e.value; p[(e.offset + kTx2) / 4] = e.value; }
    for (const Init &e : kRx) { p[e.offset / 4] = e.value; p[(e.offset + kRx2) / 4] = e.value; }
    for (const Init &e : kPcs) p[e.offset / 4] = e.value;
    for (const Init &e : kPcsMisc) p[e.offset / 4] = e.value;
    g[kPipeMux / 4] &= ~3u;
    p[kSwReset / 4] &= ~1u;
    p[kStartControl / 4] |= 3u;
    __asm__ volatile("dsb sy" ::: "memory");
    IODelay(1000);
    const bool ready = waitClear(&p[kPcsStatus1 / 4], 1u << 6, 100);
    relWin(phy);
    if (!ready) { relWin(dbi); relWin(parf); native_sony_wifi_stats[0] = (uint32_t)-14; return; }

    // SID hash table: BDF 0x100 -> stream offset 1 (0x1401)
    for (unsigned i = 0; i < 256; ++i) f[(0x2000 + 4 * i) / 4] = 0;
    f[0x2c00 / 4] &= ~1u;
    uint8_t crc = 0;
    const uint8_t bdf_bytes[2] = {0x01, 0x00};
    for (uint8_t byte : bdf_bytes) {
        crc ^= byte;
        for (int bit = 0; bit < 8; ++bit) crc = (crc & 0x80) ? (uint8_t)((crc << 1) ^ 7) : (uint8_t)(crc << 1);
    }
    f[(0x2000 + 4 * crc) / 4] = (0x100u << 16) | (1u << 8);
    d[kBusNumbers / 4] = 0x00010100;
    d[kCommand / 4] |= 0x6u;
    native_sony_wifi_stats[8] = d[0];
    native_sony_wifi_stats[0] = 14;

    IOSleep(100);
    setPin(t, kPerst, 1u | (1u << 9), 1);
    IODelay(1000);
    native_sony_wifi_stats[6] = readGpios(t);
    native_sony_wifi_stats[0] = 15;
    f[kParfLtssm / 4] |= 1u << 8;
    __asm__ volatile("dsb sy" ::: "memory");
    const uint64_t t0 = mach_absolute_time();
    unsigned ms = 0;
    for (; ms < 1000; ++ms) {
        if ((d[kPortDebug1 / 4] & (1u << 4)) && (d[kPortDebug0 / 4] & 0x3f) == 0x11) break;
        IOSleep(1);
    }
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time() - t0, &ns);
    native_sony_wifi_stats[19] = (uint32_t)(ns / 1000000);
    native_sony_wifi_stats[7] = f[kParfLtssm / 4];
    native_sony_wifi_stats[9] = d[kLinkControl / 4];
    native_sony_wifi_stats[10] = f[kParfPhyCtrl / 4];
    if (ms == 1000) { relWin(dbi); relWin(parf); native_sony_wifi_stats[0] = (uint32_t)-16; return; }
    native_sony_wifi_stats[0] = 16;

    Window atu = {}, config = {};
    if (mapWin(atu, kAtu, 0x1000) && mapWin(config, kConfig, 0x1000)) {
        volatile uint32_t *a = atu.va;
        a[0x08 / 4] = (uint32_t)kConfig;
        a[0x0c / 4] = (uint32_t)(kConfig >> 32);
        a[0x10 / 4] = (uint32_t)(kConfig + 0xfffff);
        a[0x20 / 4] = (uint32_t)((kConfig + 0xfffff) >> 32);
        a[0x14 / 4] = 1u << 24;
        a[0x18 / 4] = 0;
        a[0x00 / 4] = 0x4;
        a[0x04 / 4] = 1u << 31;
        __asm__ volatile("dsb sy" ::: "memory");
        for (unsigned i = 0; i < 5 && !(a[0x04 / 4] & (1u << 31)); ++i) IODelay(10);
        native_sony_wifi_stats[18] = config.va[0];
        native_sony_wifi_stats[0] = 17;
        if (mode >= 3 && (config.va[0] & 0xffffu) == 0x17cbu) {
            phase3EndpointProbe(atu.va, config.va, dbi.va, mode);
            diagRoot = nullptr;
        }
    } else {
        native_sony_wifi_stats[0] = (uint32_t)-17;
    }
    relWin(config); relWin(atu); relWin(dbi); relWin(parf);
}

void wifiThread(void *arg, wait_result_t) {
    thread_set_thread_name(current_thread(), "sony_wifi");
    const unsigned mode = (unsigned)(uintptr_t)arg;
    Window gcc = {}, tlmm = {}, cmddb = {}, parf = {}, dbi = {};
    if (!mapWin(gcc, kGcc, 0x80000) || !mapWin(tlmm, kTlmm, 0x60000)) {
        native_sony_wifi_stats[0] = (uint32_t)-1;
        relWin(gcc); relWin(tlmm); return;
    }
    native_sony_wifi_stats[0] = 1;
    native_sony_wifi_stats[1] = gcc.va[kVote8 / 4];
    native_sony_wifi_stats[2] = gcc.va[kVote0 / 4];
    const uint32_t gdsc = gcc.va[kGdsc / 4];
    native_sony_wifi_stats[3] = gdsc;
    native_sony_wifi_stats[4] = gcc.va[kPhyGdsc / 4];
    uint32_t off = 0;
    for (unsigned i = 0; i < sizeof(kBranches) / sizeof(kBranches[0]); ++i)
        if (gcc.va[kBranches[i] / 4] & (1u << 31)) off |= 1u << i;
    native_sony_wifi_stats[5] = off;
    native_sony_wifi_stats[6] = readGpios(tlmm.va);

    uint8_t *dbCopy = static_cast<uint8_t *>(IOMallocData(kCmdDbSize));
    if (dbCopy && mapWin(cmddb, kCmdDb, kCmdDbSize)) {
        for (uint64_t i = 0; i < kCmdDbSize; i += 4) {
            uint32_t w = cmddb.va[i / 4];
            memcpy(dbCopy + i, &w, 4);
        }
        relWin(cmddb);
        uint32_t found = 0;
        for (unsigned i = 0; i < 6; ++i) {
            sony_cmd_resource res = {};
            if (!sony_cmd_db_find(dbCopy, kCmdDbSize, kRails[i].name, 4, &res)) {
                native_sony_wifi_stats[11 + i] = res.address;
                ++found;
            }
        }
        uint32_t magic = 0;
        memcpy(&magic, dbCopy + 4, 4);
        native_sony_wifi_stats[17] = (magic == 0x0c0330dbu ? 0x100u : 0u) | found;
    }
    native_sony_wifi_stats[0] = 2;

    if (mode >= 2 && dbCopy) {
        phase2BringUp(gcc, tlmm, dbCopy, mode);
        IOFreeData(dbCopy, kCmdDbSize);
        relWin(tlmm); relWin(gcc); return;
    }
    if (dbCopy) IOFreeData(dbCopy, kCmdDbSize);
    if ((gdsc & (1u << 31)) && !(off & kNeeded) && mapWin(parf, kParf, 0x3000) && mapWin(dbi, kDbi, 0x1000)) {
        native_sony_wifi_stats[7] = parf.va[kParfLtssm / 4];
        native_sony_wifi_stats[10] = parf.va[kParfPhyCtrl / 4];
        native_sony_wifi_stats[8] = dbi.va[0];
        native_sony_wifi_stats[9] = dbi.va[kLinkControl / 4];
        native_sony_wifi_stats[0] = 3;
    }
    relWin(dbi); relWin(parf); relWin(tlmm); relWin(gcc);
}
} // namespace

extern "C" void native_sony_wifi_probe(void) {
    static const uint8_t kPdxEarlyMac[6] = {0x02, 0x53, 0x4f, 0x4e, 0x59, 0x01};
    pdxPublishMac(kPdxEarlyMac);
    unsigned stage = 0;
    if (gPhysBase < 0x80000000UL) return; // Guard QEMU virt
    if (!PE_parse_boot_argn("wifi", &stage, sizeof(stage)) || stage < 1 || native_sony_wifi_stats[0]) return;
    thread_t thread = nullptr;
    if (kernel_thread_start(wifiThread, reinterpret_cast<void *>((uintptr_t)stage), &thread) == KERN_SUCCESS) thread_deallocate(thread);
    else native_sony_wifi_stats[0] = (uint32_t)-7;
}

#include <sys/sysctl.h>
extern "C" int nw_wifi_rc_live(void) {
    if (!diagRoot) return 0;
    const uint32_t st = diagRoot[kPortDebug1 / 4];
    return st != ~0u && (st & 16u) && !(st & (1u << 29));
}
extern "C" int nw_wifi_diag_get(unsigned *, unsigned);
extern "C" {
static int wifi_rddm_read SYSCTL_HANDLER_ARGS {
    (void)oidp; (void)arg1; (void)arg2;
    unsigned words[40];
    if (req->newptr) return EPERM;
    if (nw_wifi_diag_get(words, 40)) return EBUSY;
    return SYSCTL_OUT(req, words, sizeof(words));
}
SYSCTL_PROC(_kern, OID_AUTO, pdx_wifi_rddm, CTLTYPE_OPAQUE | CTLFLAG_RD | CTLFLAG_LOCKED,
            NULL, 0, wifi_rddm_read, "S,pdx_wifi_rddm", "Bounded MHI failure snapshot");
}
