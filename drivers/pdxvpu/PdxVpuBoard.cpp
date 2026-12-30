// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 NM-VPU-V1: the board side of the Iris3 driver and its 27027 command "VPU ...".
//   VPU RO        level 0: apps SMMU, GCC, GIC, RPMh votes, firmware blob; reads only
//   VPU ROCC      level 0b: VideoCC and both GDSCs through the VideoCC window; refused unless their bus clock and MMCX are on
//   VPU ROAL      level 0c: the same GDSC words at the addresses of the device tree (0x0abf....); needs ROCC first
//   VPU SCM       asks the secure world which calls exist and whether PAS 9 is supported; changes nothing
//   VPU RUN ...   hands a command line to /usr/libexec/iris_enc_test (its --serve job runs it)
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/crypto/sha2.h>
#include <mach/kmod.h>
#include <stdarg.h>
#include <string.h>
#include "PdxVpuBoard.h"

extern "C" {
extern kmod_info_t g_kernel_kmod_info;
extern uint64_t gPhysBase, gPhysSize;
extern const uint8_t stage3_vpu_fw_z[];
extern const uint64_t stage3_vpu_fw_z_len, stage3_vpu_fw_raw_len;
int native_vpu_inflate(const uint8_t *z, uint64_t zlen, uint8_t *raw, uint64_t rawlen);
int native_vpu_job(const char *line, unsigned length);
bool sm8550_apps_smmu_lock(void) __attribute__((weak_import));
void sm8550_apps_smmu_unlock(void) __attribute__((weak_import));
int  sony_shared_peek(const char *name, unsigned offset, uint32_t *value);
int  sony_shared_arc_voted(const char *name, uint32_t *index);
int  sony_shared_vote_room(uint32_t *arcs, uint32_t *bcms);
int  pdx_vpu_bus(int on);
void pdx_scm_enter(void);
void pdx_scm_exit(void);
const struct pdx_i3 *pdx_vpu_hw(unsigned *live);
int  sony_pdx_db(const char *name, uint32_t out[8]);
int  pdx_iris_publish(void);
int  pdx_arm(unsigned level);
void pdx_vpu_fastwake_stats(uint32_t out[6]);
void pdx_target_irq_stats(uint32_t *wakeups, uint32_t *timeouts, uint32_t *rearms);
void pdx_iris_static_init(void) __asm__("__GLOBAL__sub_I_PdxIris.cpp") __attribute__((weak_import));
}

struct pdx_bw gVpuWin[VW_COUNT] = {
    {0x15000000U, 0x100000U, nullptr}, {0x00100000U, 0x1f5000U, nullptr}, {0x0aaf0000U, 0x10000U, nullptr},
    {0x0abf8000U, 0x1000U, nullptr}, {0x17100000U, 0x10000U, nullptr}, {0x0aa00000U, 0xf0000U, nullptr},
};
volatile uint32_t *vpuWindow(unsigned n) {
    struct pdx_bw &w = gVpuWin[n];
    if (w.words) return w.words;
    IODeviceMemory *memory = IODeviceMemory::withRange(w.pa, w.bytes);
    if (!memory) return nullptr;
    IOMemoryMap *map = memory->map(kIOMapAnywhere | kIOMapInhibitCache);
    memory->release();
    if (map) w.words = reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress());
    return w.words;
}
uint32_t vpuRd(unsigned n, uint32_t off) {
    volatile uint32_t *w = vpuWindow(n);
    if (!w || (off & 3U) || off >= gVpuWin[n].bytes) return 0xffffffffU;
    __asm__ volatile("dsb sy" ::: "memory");
    const uint32_t v = w[off / 4U];
    __asm__ volatile("dsb sy" ::: "memory");
    return v;
}

static char *gOut;
static unsigned gSize, gUsed;
void vpuSay(const char *format, ...) {
    if (!gOut || gUsed + 1U >= gSize) return;
    va_list args;
    va_start(args, format);
    const int n = vsnprintf(gOut + gUsed, gSize - gUsed, format, args);
    va_end(args);
    if (n > 0) gUsed = gUsed + static_cast<unsigned>(n) < gSize ? gUsed + static_cast<unsigned>(n) : gSize - 1U;
}

// ---- the signed firmware, inflated once and checked against the digest the driver pins ----
static uint8_t *gFw;
static int gFwState = 1;            // 1 not tried, 0 good, <0 bad
int vpuFirmware(const uint8_t **bytes, uint32_t *length) {
    if (gFwState == 1) {
        static const uint8_t want[32] = {0xa1, 0x48, 0xb2, 0x6e, 0x22, 0xac, 0x4d, 0x8b, 0x7c, 0xa0, 0x13, 0xe5, 0x23, 0xee, 0xf9, 0x2f,
                                         0x23, 0xc7, 0x5b, 0xd1, 0xfa, 0x6d, 0xc9, 0x69, 0x39, 0x89, 0x53, 0xb1, 0x07, 0x19, 0x19, 0x49};
        uint8_t got[32];
        SHA256_CTX h;
        if (stage3_vpu_fw_raw_len != kVpuFwBytes) return gFwState = -22;
        gFw = static_cast<uint8_t *>(IOMallocData(kVpuFwBytes));
        if (!gFw) return -12;
        const int rc = native_vpu_inflate(stage3_vpu_fw_z, stage3_vpu_fw_z_len, gFw, kVpuFwBytes);
        SHA256_Init(&h);
        SHA256_Update(&h, gFw, kVpuFwBytes);
        SHA256_Final(got, &h);
        gFwState = rc ? -5 : memcmp(got, want, 32) ? -13 : 0;
    }
    if (!gFwState && bytes) *bytes = gFw;
    if (!gFwState && length) *length = kVpuFwBytes;
    return gFwState;
}

// ---- level 0 ----
static int roSmmu() {
    if (!sm8550_apps_smmu_lock || !sm8550_apps_smmu_unlock || !vpuWindow(VW_APPS) || !sm8550_apps_smmu_lock()) return -19;
    uint32_t used[4] = {}, valid = 0, vpu = 0;
    vpuSay("smmu cr0=%x id=%x/%x/%x gfsr=%x cb5fsr=%x\n", vpuRd(VW_APPS, 0), vpuRd(VW_APPS, 0x20), vpuRd(VW_APPS, 0x24),
           vpuRd(VW_APPS, 0x28), vpuRd(VW_APPS, 0x48), vpuRd(VW_APPS, 0x85058));
    for (uint32_t i = 0; i < 105U; ++i) {
        const uint32_t m = vpuRd(VW_APPS, 0x800U + 4U * i), r = vpuRd(VW_APPS, 0xc00U + 4U * i);
        if (!(m >> 31)) {
            if (m || r) vpuSay("(%u:%x>%x) ", i, m, r);
            continue;
        }
        ++valid;
        if (((r >> 16) & 3U) == 0 && (r & 255U) < 128U) used[(r & 255U) >> 5] |= 1U << (r & 31U);
        for (unsigned k = 0; k < 6U; ++k) {
            static const uint32_t sid[6] = {0x1940U, 0x1941U, 0x1943U, 0x1944U, 0x1945U, 0x1947U};
            if (!((m ^ sid[k]) & ~(m >> 16) & 0x7fffU)) ++vpu;
        }
        vpuSay("%u:%x>%x ", i, m, r);
    }
    vpuSay("\nvalid=%u vpu_match=%u\nbanks", valid, vpu);
    for (uint32_t b = 0; b < 70U; ++b) {
        const uint32_t ctl = vpuRd(VW_APPS, 0x80000U + 0x1000U * b), bar = vpuRd(VW_APPS, 0x1000U + 4U * b), two = vpuRd(VW_APPS, 0x1800U + 4U * b);
        const bool ref = used[b >> 5] & (1U << (b & 31U));
        if (ref || ctl) vpuSay(" %u%s=%x/%x/%x", b, ref ? "*" : "", ctl, bar, two);
    }
    vpuSay("\nfree");
    for (uint32_t b = 0; b < 69U; ++b)
        if (!(used[b >> 5] & (1U << (b & 31U))) && !vpuRd(VW_APPS, 0x80000U + 0x1000U * b)) vpuSay(" %u", b);
    vpuSay("\n");
    sm8550_apps_smmu_unlock();
    return vpu ? -16 : 0;
}
static bool busOn() {
    const uint32_t ahb = vpuRd(VW_GCC, 0x32004U);
    uint32_t mmcx = 0;
    const int e = sony_shared_arc_voted("mmcx.lvl", &mmcx);     // acknowledged votes: an RPMh read returns 0 here
    vpuSay("bus ahb=%x mmcx=%d(%d)\n", ahb, mmcx, e);
    return vpuBusUp() && !e && mmcx;
}
static int ro() {
    int first = roSmmu();
    vpuSay("smmu rc=%d\ngcc", first);
    for (uint32_t off = 0x32000U; off < 0x32040U; off += 4U) vpuSay(" %x=%x", off, vpuRd(VW_GCC, off));
    vpuSay("\n");
    static const char *const names[] = {"mmcx.lvl", "mxc.lvl", "mx.lvl", "cx.lvl", "MM1", "MC0", "CN0", "SH1", "SH0", "ACV"};
    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        uint32_t v = 0, w = 99, d[8] = {};
        const int e = sony_shared_peek(names[i], 0, &v), a = sony_shared_arc_voted(names[i], &w), b = sony_pdx_db(names[i], d);
        vpuSay("%s peek=%x(%d) voted=%d(%d) db=%d %x %x %x %x %x %x %x\n", names[i], v, e, static_cast<int>(w), a, b,
               d[0], d[1], d[2], d[3], d[4], d[5], d[6]);
    }
    uint32_t arcs = 0, bcms = 0;
    (void)sony_shared_vote_room(&arcs, &bcms);
    vpuSay("votes arcs=%u/8 bcms=%u/16\n", arcs, bcms);
    const uint32_t w = 206U / 32U * 4U, bit = 1U << (206U % 32U);
    volatile uint32_t *g = vpuWindow(VW_GICD);
    vpuSay("gic ctlr=%x typer=%x id206 grp=%u en=%u pend=%u act=%u prio=%x cfg=%u route=%x_%x\n", vpuRd(VW_GICD, 0), vpuRd(VW_GICD, 4),
           !!(vpuRd(VW_GICD, 0x80U + w) & bit), !!(vpuRd(VW_GICD, 0x100U + w) & bit), !!(vpuRd(VW_GICD, 0x200U + w) & bit),
           !!(vpuRd(VW_GICD, 0x300U + w) & bit), (vpuRd(VW_GICD, 0x400U + 204U) >> 16) & 255U,
           (vpuRd(VW_GICD, 0xc00U + 206U / 16U * 4U) >> (206U % 16U * 2U)) & 3U, g ? vpuRd(VW_GICD, 0x6000U + 8U * 206U + 4U) : 0,
           g ? vpuRd(VW_GICD, 0x6000U + 8U * 206U) : 0);
    const int f = vpuFirmware(nullptr, nullptr);
    const bool clash = kVpuPil < gPhysBase + gPhysSize && gPhysBase < kVpuPil + kVpuPilBytes;
    vpuSay("fw vpu30_4v sha256=%s(%d) bytes=%u pil=%x+%x ram=%llx+%llx managed=%d\n", f ? "BAD" : "ok", f, kVpuFwBytes, kVpuPil, kVpuPilBytes,
           static_cast<unsigned long long>(gPhysBase), static_cast<unsigned long long>(gPhysSize), clash);
    if (!first && (f || clash)) first = f ? f : -16;
    return first;
}
static bool gRocc;
static int rocc(bool alias) {
    static const uint32_t at[] = {0x0, 0x4, 0x8, 0xc, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28, 0x2c, 0x30, 0x34, 0x38, 0x3c,
        0x1000, 0x1010, 0x8000, 0x8004, 0x804c, 0x8050, 0x8064, 0x8070, 0x80a4, 0x80a8, 0x80b8, 0x80c4, 0x80f4, 0x8124, 0x8140};
    if (!busOn()) {vpuSay("refused: VideoCC bus clock or MMCX is off\n"); return -11;}
    if (!alias) {
        for (unsigned i = 0; i < sizeof(at) / sizeof(at[0]); ++i) vpuSay("%x=%x ", at[i], vpuRd(VW_VCC, at[i]));
        vpuSay("\n");
        gRocc = true;
        return 0;
    }
    if (!gRocc) return -1;
    static const uint32_t w[] = {0x4c, 0x50, 0xa4, 0xa8};
    int same = 1;
    for (unsigned i = 0; i < 4U; ++i) {
        const uint32_t a = vpuRd(VW_VCC, 0x8000U + w[i]), b = vpuRd(VW_ALIAS, w[i]);
        same &= a == b;
        vpuSay("%x: vcc=%x dts=%x\n", 0x8000U + w[i], a, b);
    }
    vpuSay("same=%d\n", same);
    return 0;
}

int64_t vpuSmc(uint64_t fn, uint64_t args, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t *status) {
    int64_t ret = -1;
    for (unsigned busy = 0; busy < 20U; ++busy) {
        uint64_t f = fn, session = 0;
        for (unsigned resume = 0; resume < 100001U; ++resume) {
            register uint64_t x0 __asm__("x0") = f, x1 __asm__("x1") = args, x2 __asm__("x2") = a, x3 __asm__("x3") = b, x4 __asm__("x4") = c,
                              x5 __asm__("x5") = d, x6 __asm__("x6") = session, x7 __asm__("x7") = 0;
            __asm__ volatile("smc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6), "+r"(x7)
                             :: "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "cc", "memory");
            ret = static_cast<int64_t>(x0);
            *status = x1;
            if (ret != 1) break;
            f = 1;
            session = x6;
        }
        if (ret != -12) break;
        IOSleep(30);
    }
    return ret;
}
// ---- entry points ----
static int permitRo(void *, const volatile uint32_t *base, uint32_t pa, uint32_t length) {
    return base && base == gVpuWin[VW_APPS].words && pa == gVpuWin[VW_APPS].pa && length == gVpuWin[VW_APPS].bytes ? 0 : -1;
}
static uint32_t gPublished;                 // 0 no, 1 classes registered, 2 service up, 3 given up
static int gRoInstall = 1;
extern "C" int pdx_vpu_publish(void) { // single mediaWorker writer, concurrent diagnostic readers
    if (gPublished >= 2U || !&pdx_iris_static_init) return 0;
    if (!IOService::getResourceService()) return -19;
    if (!gPublished) {
        void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
        if (!handle) {(void)OSMetaClass::postModLoad(nullptr); return -12;}
        pdx_iris_static_init();
        __atomic_store_n(&gPublished, OSMetaClass::postModLoad(handle) == kOSReturnSuccess ? 1U : 3U, __ATOMIC_RELEASE);
        if (gPublished == 3U) return -5;
    }
    if (gRoInstall) {
        const struct pdx_ro grant = {vpuWindow(VW_APPS), gVpuWin[VW_APPS].pa, gVpuWin[VW_APPS].bytes, nullptr, permitRo};
        __atomic_store_n(&gRoInstall, pdx_ro_install(&grant), __ATOMIC_RELEASE);
    }
    const int rc = pdx_iris_publish();
    if (!rc) __atomic_store_n(&gPublished, 2U, __ATOMIC_RELEASE);
    return rc;
}
extern "C" unsigned pdx_vpu_report(char *text, unsigned size) {
    if (!size || !text) return 0U;
    unsigned live = 0;
    const struct pdx_i3 *h = pdx_vpu_hw(&live);
    char version[129] = {}, validated[129] = {};
    const unsigned bn = h ? __atomic_load_n(&h->boot_size, __ATOMIC_ACQUIRE) : 0;
    const unsigned err = h ? __atomic_load_n(&h->boot_error, __ATOMIC_ACQUIRE) : 0;
    for (unsigned i = 0; i < bn && i < 128; ++i) {
        const uint8_t c = h->boot_version[i];
        validated[i] = c >= 32 && c < 127 ? char(c) : c ? '.' : 0;
    }
    if (h) for (unsigned i = 0; i < h->version_size && i < 128U; ++i) version[i] = h->version[i] >= 32 && h->version[i] < 127 ? static_cast<char>(h->version[i]) : h->version[i] ? '.' : 0;
    const int n = h ? snprintf(text, size, "vpu v2 published=%u level=%u held=%x fault=%u poison=%u all_off=%u broken=%u dma_live=%u cb=%u status=%x polls=%u version=%s boot_version=%s boot_bytes=%u step=%u rc=%d",
                               __atomic_load_n(&gPublished, __ATOMIC_ACQUIRE), h->gate.level, h->gate.held, h->gate.fault, h->gate.poison, h->gate.all_off, h->broken, live, h->lease_cb, h->last_status, h->polls, version, validated, bn, err >> 16, (int)(int16_t)err)
                    : snprintf(text, size, "vpu v2 cold published=%u ro=%d fw=%d", __atomic_load_n(&gPublished, __ATOMIC_ACQUIRE), __atomic_load_n(&gRoInstall, __ATOMIC_ACQUIRE), gFwState);
    if (n <= 0) { text[0] = 0; return 0U; }
    return static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1U;
}
extern "C" unsigned pdx_vpu_ctl(const char *args, char *out, unsigned size) {
    while (*args == ' ') ++args;
    gOut = out;
    gSize = size;
    gUsed = 0;
    out[0] = 0;
    int rc = -22;
    char line[513];
    if (!strcmp(args, "RO")) rc = ro();
    else if (!strcmp(args, "ROCC")) rc = rocc(false);
    else if (!strcmp(args, "ROAL")) rc = rocc(true);
    else if (!strcmp(args, "BUS 1") || !strcmp(args, "BUS 0")) rc = pdx_vpu_bus(args[4] == '1');
    else if (!strncmp(args, "ARM ", 4) && args[4] >= '0' && args[4] <= '6' && !args[5]) rc = pdx_arm(static_cast<unsigned>(args[4] - '0'));
    else if (!strcmp(args, "AUTO 1") || !strcmp(args, "AUTO 0")) {vpuAuto(args[5] == '1'); rc = 0;}
    else if (!strcmp(args, "EV") || !strcmp(args, "EV CLEAR")) {vpuSay("%s", vpuEvidence(args[2] != 0)); rc = 0;}
    else if (!strncmp(args, "RUN ", 4)) rc = native_vpu_job(args + 4, static_cast<unsigned>(strnlen(args + 4, 200)));
    else if (!*args) {
        uint32_t fwk[6] = {}, irqW = 0, irqTo = 0, irqRe = 0;
        pdx_vpu_fastwake_stats(fwk);
        pdx_target_irq_stats(&irqW, &irqTo, &irqRe);
        (void)pdx_vpu_report(line, sizeof(line));
        vpuSay("%s fwk=%u hot=%u ioff=%u soff=%u cch=%u irqw=%u/%u\n", line, fwk[0], fwk[1], fwk[2], fwk[3], fwk[5], irqW, irqTo);
        rc = 0;
    }
    vpuSay("%s VPU rc=%d\n", rc ? "ERR" : "OK", rc);
    return gUsed;
}
