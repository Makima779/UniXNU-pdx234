// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 NM-VPU-V1 stage 2: what the Iris3 driver asks of this board for levels 1-4. Nothing here runs before "VPU ARM <level>".
// Register values: videocc-kalama.ko (v2), msm_video.ko __power_on_iris3 / __power_off_iris3(_controller), and the camera's accepted
// sequences on this phone (PdxCamHwCore.h, PdxCamStreamCore.h).
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <string.h>
#include "PdxVpuBoard.h"
extern "C" {
#include "target.h"
#include "iris3.h"
#include "pdx_vpu_fastwake_core.h"
bool sm8550_apps_smmu_lock(void) __attribute__((weak_import));
void sm8550_apps_smmu_unlock(void) __attribute__((weak_import));
int  sony_shared_gcc_update(uint32_t offset, uint32_t clear, uint32_t set);
int  sony_shared_arc_voted(const char *name, uint32_t *index);
int  pdx_reserved(unsigned is_cb, unsigned index);
void pdx_scm_enter(void);
void pdx_scm_exit(void);
int  pdx_vpu_bus(int on);
int  pdx_vpu_protect(void);
vm_offset_t kvtophys(vm_offset_t va);
uint8_t *pdx_vpu_pil(int on);
}

static char gEv[24576];
static unsigned gEvUsed;
static void note(const char *format, va_list a) {
    if (gEvUsed + 512U >= sizeof(gEv)) {        // keep the newest half
        const unsigned from = sizeof(gEv) / 2U;
        memmove(gEv, gEv + from, gEvUsed - from);
        gEvUsed -= from;
        gEv[gEvUsed] = 0;
    }
    const int n = vsnprintf(gEv + gEvUsed, sizeof(gEv) - gEvUsed, format, a);
    if (n > 0) gEvUsed = gEvUsed + static_cast<unsigned>(n) < sizeof(gEv) ? gEvUsed + static_cast<unsigned>(n) : sizeof(gEv) - 1U;
}
void vpuLog(const char *format, ...) {
    va_list a;
    va_start(a, format);
    note(format, a);
    va_end(a);
}
extern "C" void pdx_vpu_sayf(const char *format, ...) __attribute__((format(printf, 1, 2)));
extern "C" void pdx_vpu_sayf(const char *format, ...) {
    va_list a;
    va_start(a, format);
    note(format, a);
    va_end(a);
}
extern "C" void pdx_vpu_note(const char *what, unsigned a, unsigned b, unsigned c) {vpuLog("%s %x %x %x\n", what, a, b, c);}
const char *vpuEvidence(bool clear) {
    if (clear) gEvUsed = 0, gEv[0] = 0;
    return gEv;
}

static void wr(unsigned n, uint32_t off, uint32_t v) {
    volatile uint32_t *w = vpuWindow(n);
    __asm__ volatile("dsb sy" ::: "memory");
    if (w && off < gVpuWin[n].bytes) w[off / 4U] = v;
    __asm__ volatile("dsb sy" ::: "memory");
}
static bool poll(unsigned n, uint32_t off, uint32_t mask, uint32_t want, unsigned us) {
    for (unsigned t = 0; t <= us; t += 5U) {
        const uint32_t v = vpuRd(n, off);
        if (v != 0xffffffffU && (v & mask) == want) return true;
        IODelay(5);
    }
    return false;
}

// ---- the register bus of VideoCC: gcc_video_ahb_clk and gcc_video_xo_clk, off at boot on this system ----
static unsigned gBus;                   // branches this code turned on
extern "C" int pdx_vpu_bus(int on) {
    static const uint32_t at[2] = {0x32004U, 0x32030U};
    int rc = 0;
    if (on) {
        uint32_t mmcx = 0;
        if (sony_shared_arc_voted("mmcx.lvl", &mmcx) || !mmcx) return PDX_DENIED;
        for (unsigned i = 0; i < 2U; ++i) {
            if (!(vpuRd(VW_GCC, at[i]) & 1U)) {
                gBus |= 1U << i;
                rc |= sony_shared_gcc_update(at[i], 0, 1U);
            }
            // The register clock gates itself while idle (bit 1), so bit 31 says nothing; gcc-kalama.ko only writes bit 0 as well.
            if (!poll(VW_GCC, at[i], i ? 0x80000001U : 1U, 1U, 200U)) rc |= 0x100;
        }
        IODelay(20);
    } else for (unsigned i = 2; i-- > 0U;) if (gBus & (1U << i)) {
        rc |= sony_shared_gcc_update(at[i], 1U, 0);
        if (!poll(VW_GCC, at[i], 1U, 0, 200U)) rc |= 0x100;
        else gBus &= ~(1U << i);
    }
    vpuLog("bus %d rc=%x ahb=%x xo=%x\n", on, rc, vpuRd(VW_GCC, at[0]), vpuRd(VW_GCC, at[1]));
    return rc ? PDX_IO : 0;
}
bool vpuBusUp() {return (vpuRd(VW_GCC, 0x32004U) & 1U) && (vpuRd(VW_GCC, 0x32030U) & 0x80000001U) == 1U;}

// ---- power ----
static int gdsc(uint32_t off, bool on) {
    const uint32_t old = vpuRd(VW_ALIAS, off);
    if (old == 0xffffffffU) return PDX_IO;
    wr(VW_ALIAS, off, on ? old & ~3U : old | 1U);       // SW_COLLAPSE; HW_CONTROL stays off
    (void)vpuRd(VW_ALIAS, off);
    IODelay(1);
    const bool ok = poll(VW_ALIAS, off + 4U, 0x18000U, on ? 0x10000U : 0x8000U, 1500U) && poll(VW_ALIAS, off, 0x80000000U, on ? 0x80000000U : 0, 100U);
    vpuLog("gdsc %x %s ok=%d %x->%x/%x vcc=%x/%x\n", off, on ? "on" : "off", ok, old, vpuRd(VW_ALIAS, off), vpuRd(VW_ALIAS, off + 4U),
           vpuRd(VW_VCC, 0x8000U + off), vpuRd(VW_VCC, 0x8004U + off));
    return ok ? 0 : PDX_IO;
}
static int branch(uint32_t off, bool on) {
    const uint32_t old = vpuRd(VW_VCC, off);
    if (old == 0xffffffffU) return PDX_IO;
    wr(VW_VCC, off, on ? old | 1U : old & ~1U);
    const bool ok = on ? poll(VW_VCC, off, 0x80000001U, 1U, 500U) : poll(VW_VCC, off, 1U, 0, 100U);
    vpuLog("branch %x %s ok=%d %x->%x\n", off, on ? "on" : "off", ok, old, vpuRd(VW_VCC, off));
    return ok ? 0 : PDX_IO;
}
static int source(uint32_t cfg) {
    wr(VW_VCC, 0x8004U, cfg);
    wr(VW_VCC, 0x8000U, vpuRd(VW_VCC, 0x8000U) | 1U);
    const bool ok = poll(VW_VCC, 0x8000U, 1U, 0, 500U) && (vpuRd(VW_VCC, 0x8004U) & 0x71fU) == cfg;
    vpuLog("rcg cfg=%x ok=%d cmd=%x cfg=%x div=%x/%x\n", cfg, ok, vpuRd(VW_VCC, 0x8000U), vpuRd(VW_VCC, 0x8004U), vpuRd(VW_VCC, 0x80c4U), vpuRd(VW_VCC, 0x8070U));
    return ok ? 0 : PDX_IO;
}
static bool gPll, gClocks;
static int pll(bool on) {
    if (!on) {
        if (!gPll) return 0;
        wr(VW_VCC, 0, vpuRd(VW_VCC, 0) & ~1U);
        wr(VW_VCC, 0x18U, vpuRd(VW_VCC, 0x18U) & ~7U);
        wr(VW_VCC, 4U, 0);
        const bool ok = !(vpuRd(VW_VCC, 0) & 1U) && !(vpuRd(VW_VCC, 4U) & 1U);
        vpuLog("pll0 off ok=%d mode=%x op=%x\n", ok, vpuRd(VW_VCC, 0), vpuRd(VW_VCC, 4U));
        if (ok) gPll = false;
        return ok ? 0 : PDX_IO;
    }
    const uint32_t mode = vpuRd(VW_VCC, 0), op = vpuRd(VW_VCC, 4U);
    if (mode == 0xffffffffU || (mode & 1U) || (op & 1U)) {vpuLog("pll0 busy mode=%x op=%x\n", mode, op); return PDX_DENIED;}
    gPll = true;
    // lucid ole, 19.2 MHz * (0x25 + 0x8000/0x10000) = 720 MHz; video_cc_pll0_config_kalama_v2
    static const uint32_t set[][2] = {{0x10U, 0x44440025U}, {0x14U, 0x8000U}, {0x20U, 0x20485699U}, {0x24U, 0x00182261U}, {0x28U, 0x82aa299cU},
                                      {0x1cU, 5U}, {0x30U, 3U}, {0x34U, 0x9000U}, {0x38U, 0x34U}};
    for (unsigned i = 0; i < sizeof(set) / sizeof(set[0]); ++i) wr(VW_VCC, set[i][0], set[i][1]);
    wr(VW_VCC, 4U, 0);
    wr(VW_VCC, 0, mode | 4U);
    if ((vpuRd(VW_VCC, 0x10U) & 0xffffU) != 0x25U || (vpuRd(VW_VCC, 0x14U) & 0xffffU) != 0x8000U) return PDX_IO;
    wr(VW_VCC, 4U, 1U);
    const bool lock = poll(VW_VCC, 0, 0x80000000U, 0x80000000U, 2000U);
    if (lock) {
        wr(VW_VCC, 0x18U, vpuRd(VW_VCC, 0x18U) | 7U);
        wr(VW_VCC, 0, vpuRd(VW_VCC, 0) | 1U);
    }
    vpuLog("pll0 on lock=%d mode=%x op=%x l=%x a=%x user=%x\n", lock, vpuRd(VW_VCC, 0), vpuRd(VW_VCC, 4U), vpuRd(VW_VCC, 0x10U), vpuRd(VW_VCC, 0x14U), vpuRd(VW_VCC, 0x18U));
    return lock ? 0 : PDX_IO;
}
// msm_video.ko __power_off_iris3 +0x1e4..0x354: a poll that runs out is reported and the sequence goes on, as in the original
static void codecQuiet() {
    unsigned miss = 0;
    wr(VW_VIDEO, 0xb0088U, 0);
    for (unsigned i = 0; i < 4U; ++i) if (!poll(VW_VIDEO, 0x70U + 4U * i, 0x400000U, 0x400000U, 5000U)) miss |= 1U << i;
    wr(VW_VIDEO, 0x1f000U, 3U);
    if (!poll(VW_VIDEO, 0x1f004U, 3U, 3U, 2000U)) miss |= 0x10U;
    wr(VW_VIDEO, 0x1f000U, 0);
    if (!poll(VW_VIDEO, 0x1f004U, 3U, 0, 2000U)) miss |= 0x20U;
    wr(VW_VIDEO, 0xa0160U, 3U);
    wr(VW_VIDEO, 0xa0160U, 2U);
    wr(VW_VIDEO, 0xa0160U, 0);
    vpuLog("codec quiet miss=%x idle=%x %x %x %x\n", miss, vpuRd(VW_VIDEO, 0x70U), vpuRd(VW_VIDEO, 0x74U), vpuRd(VW_VIDEO, 0x78U), vpuRd(VW_VIDEO, 0x7cU));
}
// msm_video.ko __power_off_iris3_controller +0x14..0x160
static void controllerQuiet() {
    unsigned miss = 0;
    wr(VW_VIDEO, 0xa0168U, 3U);
    wr(VW_VIDEO, 0xe0000U, vpuRd(VW_VIDEO, 0xe0000U) | 1U);
    if (!poll(VW_VIDEO, 0xe0004U, 1U, 1U, 2000U)) miss |= 1U;
    wr(VW_VIDEO, 0xb005cU, vpuRd(VW_VIDEO, 0xb005cU) | 1U);
    if (!poll(VW_VIDEO, 0xb0060U, 1U, 1U, 2000U)) miss |= 2U;
    wr(VW_VIDEO, 0xb0054U, 0);
    if (!poll(VW_VIDEO, 0xb0058U, 0xffffffffU, 0, 2000U)) miss |= 4U;
    wr(VW_VIDEO, 0xc0014U, 3U);
    wr(VW_VIDEO, 0xc0018U, 1U);
    wr(VW_VIDEO, 0xc0018U, 0);
    wr(VW_VIDEO, 0xc0014U, 0);
    vpuLog("controller quiet miss=%x noc=%x cpu=%x bridge=%x\n", miss, vpuRd(VW_VIDEO, 0xe0004U), vpuRd(VW_VIDEO, 0xb0060U), vpuRd(VW_VIDEO, 0xb0058U));
}

// ---- memory: a write-combined pool for the queues and a cached block for the translation tables ----
constexpr uint32_t kPool = 0x400000U;
static uint8_t *gPoolVa, *gTabVa;
static uint64_t gPoolPa, gTabPa;
static struct {uint32_t at, bytes;} gUse[8];
// The kernel has no 4 MiB contiguous block left once the system is up. These 12 MiB are conventional low DRAM the kernel does not manage
// (0xc7cc0000-0xd4d00000, MemoryMapLib.c); its other users: modem 0xc8000000-0xcc000000, audio 0xd0000000, secure-world metadata
// 0xd0200000-0xd0600000, rmtfs 0xd4a80000.
constexpr uint64_t kLowTables = 0xd1000000ULL, kLowPool = 0xd1800000ULL, kLowEnd = 0xd1c00000ULL;
static uint8_t *low(uint64_t pa, uint32_t bytes) {
    IODeviceMemory *m = IODeviceMemory::withRange(pa, bytes);
    IOMemoryMap *map = m ? m->map(kIOMapAnywhere | kIOMapWriteCombineCache) : nullptr;
    if (m) m->release();
    return map ? reinterpret_cast<uint8_t *>(map->getVirtualAddress()) : nullptr;
}
static int lowMemory() {
    if (gTabVa) return 0;
    IODeviceMemory *m = IODeviceMemory::withRange(0x1d84000, 0x1000);       // the UFS host keeps the request lists the boot loader made
    IOMemoryMap *map = m ? m->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (m) m->release();
    if (!map) return -12;
    const volatile uint32_t *u = reinterpret_cast<const volatile uint32_t *>(map->getVirtualAddress());
    const uint64_t lists[2] = {static_cast<uint64_t>(u[0x54 / 4]) << 32 | u[0x50 / 4], static_cast<uint64_t>(u[0x74 / 4]) << 32 | u[0x70 / 4]};
    map->release();
    for (const uint64_t l : lists) if (l < kLowEnd && l + 0x4000U > kLowTables) {vpuLog("ufs list %llx in the way\n", l); return -16;}
    uint8_t *t = low(kLowTables, PDX_TABLE_BYTES), *p = low(kLowPool, kPool);
    if (!t || !p) return -12;
    uint64_t before = 0, after = 0;         // nobody may be writing here
    unsigned used = 0;
    for (unsigned pass = 0; pass < 2U; ++pass) {
        uint64_t &sum = pass ? after : before;
        for (uint32_t i = 0; i < kPool; i += 64U) sum = sum * 31U + *reinterpret_cast<volatile uint64_t *>(p + i), used += *reinterpret_cast<volatile uint64_t *>(p + i) != 0;
        for (uint32_t i = 0; i < PDX_TABLE_BYTES; i += 64U) sum = sum * 31U + *reinterpret_cast<volatile uint64_t *>(t + i), used += *reinterpret_cast<volatile uint64_t *>(t + i) != 0;
        if (!pass) IOSleep(200);
    }
    vpuLog("low memory ufs=%llx/%llx sum=%llx/%llx nonzero=%u\n", lists[0], lists[1], before, after, used);
    if (before != after) return -16;
    gTabVa = t; gPoolVa = p; gTabPa = kLowTables; gPoolPa = kLowPool;
    return 0;
}
// Session buffers (NM-VPU-V2): wired, cached kernel memory in single pages, reached by the VPU only through the page tables. The engine
// cleans and invalidates what the processor touches; buffers private to the VPU are cleaned once here and never touched again.
static struct {IOBufferMemoryDescriptor *md; uintptr_t kva; uint32_t bytes;} gHeap[128];
static uint32_t gHeapBytes, gHeapPeak;
extern "C" uint64_t pdx_vpu_page(uint64_t kva) {return kvtophys(static_cast<vm_offset_t>(kva));}
static int cleanCache(const void *a, uint32_t n);
static int heapPin(uint32_t bytes, struct pdx_backing *b) {
    if (!bytes || (bytes & 4095U) || bytes > 0x14000000U || gHeapBytes + bytes > 0x30000000U) return PDX_DENIED;
    for (auto &h : gHeap) if (!h.md) {
        IOBufferMemoryDescriptor *md = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, kIODirectionInOut, bytes, PAGE_SIZE);
        if (!md) return PDX_IO;
        if (md->prepare()) {md->release(); return PDX_IO;}
        h.md = md;
        h.kva = reinterpret_cast<uintptr_t>(md->getBytesNoCopy());
        h.bytes = bytes;
        gHeapBytes += bytes;
        if (gHeapBytes > gHeapPeak) gHeapPeak = gHeapBytes;
        cleanCache(reinterpret_cast<const void *>(h.kva), bytes);
        *b = {h.kva, h.kva, bytes};
        return 0;
    }
    return PDX_IO;
}
static int heapUnpin(const struct pdx_backing *b) {
    for (auto &h : gHeap) if (h.md && h.kva == b->kva && h.bytes == b->bytes) {
        h.md->complete();
        h.md->release();
        gHeapBytes -= h.bytes;
        h = {};
        return 0;
    }
    return PDX_DIRTY;
}
static int pin(void *, uint32_t bytes, int cached, struct pdx_backing *b) {
    if (cached & 2) return heapPin(bytes, b);
    if (cached || !bytes || (bytes & 4095U) || bytes > kPool) return PDX_DENIED;
    uint32_t at = 0;
    for (unsigned again = 1; again;) {
        again = 0;
        for (auto &u : gUse) if (u.bytes && at < u.at + u.bytes && u.at < at + bytes) {at = u.at + u.bytes; again = 1;}
    }
    if (at + bytes > kPool) return PDX_IO;
    for (auto &u : gUse) if (!u.bytes) {
        u.at = at;
        u.bytes = bytes;
        *b = {gPoolPa + at, reinterpret_cast<uintptr_t>(gPoolVa) + at, bytes};
        return 0;
    }
    return PDX_IO;
}
static int unpin(void *, const struct pdx_backing *b) {
    if (b->phys >> 63) return heapUnpin(b);
    for (auto &u : gUse) if (u.bytes && b->bytes == u.bytes && b->phys == gPoolPa + u.at) {u.bytes = 0; return 0;}
    return PDX_DIRTY;
}

// ---- the context bank: PdxCamStreamCore.h pdx_smmu_op, same values, same order. Caller holds the apps SMMU lock ----
static struct pdx_ticket gTicket;
static bool gFenced, gBankOn;             // gBankOn: the bank has been ours to program; before that its fault bits are reset noise
static bool setApps(uint32_t off, uint32_t v, uint32_t ignore) {
    wr(VW_APPS, off, v);
    return !((vpuRd(VW_APPS, off) ^ v) & ~ignore);
}
static bool flushBank(uint32_t cb) {
    wr(VW_APPS, cb + 0x618U, 0);
    wr(VW_APPS, cb + 0x7f0U, 0);
    return poll(VW_APPS, cb + 0x7f4U, 1U, 0, 5000U);
}
static int bank(uint32_t n, bool on) {
    const uint32_t cb = 0x80000U + 0x1000U * n, oas = (vpuRd(VW_APPS, 0x28U) >> 4) & 15U;
    if (!on) {
        const bool ok = setApps(cb, 0, 0) && flushBank(cb);
        if (ok) gBankOn = false;
        vpuLog("cb%u off ok=%d sctlr=%x fsr=%x\n", n, ok, vpuRd(VW_APPS, cb), vpuRd(VW_APPS, cb + 0x58U));
        return ok ? 0 : PDX_DIRTY;
    }
    gFenced = false;
    gBankOn = true;
    bool ok = setApps(cb, 0, 0) && setApps(0x1800U + 4U * n, 1U, 0) && setApps(0x1000U + 4U * n, 0x10000U, 0) &&
              setApps(cb + 0x20U, static_cast<uint32_t>(gTabPa), 0) && setApps(cb + 0x24U, static_cast<uint32_t>(gTabPa >> 32), 0) &&
              setApps(cb + 0x10U, oas | (7U << 15), 0x60U) && setApps(cb + 0x30U, 0x80800020U, 0) && setApps(cb + 0x38U, 0x44U, 0);
    if (ok) {
        wr(VW_APPS, cb + 0x58U, 0xffffffffU);
        ok = !(vpuRd(VW_APPS, cb + 0x58U) & 0x800001feU) && flushBank(cb) && setApps(cb, 0x21U, 0);
    }
    vpuLog("cb%u on ok=%d sctlr=%x cba2r=%x cbar=%x ttbr=%x_%x tcr=%x/%x mair=%x fsr=%x\n", n, ok, vpuRd(VW_APPS, cb), vpuRd(VW_APPS, 0x1800U + 4U * n),
           vpuRd(VW_APPS, 0x1000U + 4U * n), vpuRd(VW_APPS, cb + 0x24U), vpuRd(VW_APPS, cb + 0x20U), vpuRd(VW_APPS, cb + 0x30U), vpuRd(VW_APPS, cb + 0x10U),
           vpuRd(VW_APPS, cb + 0x38U), vpuRd(VW_APPS, cb + 0x58U));
    return ok ? 0 : PDX_IO;
}
static int contextOk(void *, const struct pdx_ticket *t, const struct pdx_backing *b) {
    return b->phys == gTabPa && vpuRd(VW_APPS, 0x1800U + 4U * t->cb) == 1U && vpuRd(VW_APPS, 0x1000U + 4U * t->cb) == 0x10000U ? 0 : PDX_DENIED;
}
/* Zero only when the VPU's streams can reach nothing but a domain of ours: either no stream entry matches any of its six IDs and
 * unmatched streams fault (CR0.USFCFG), or the two entries we own lead to our bank and that bank translates through our root. */
static int blocked(void *) {
    if (!sm8550_apps_smmu_lock || !sm8550_apps_smmu_unlock || !sm8550_apps_smmu_lock()) return PDX_DENIED;
    static const uint32_t ids[6] = {0x1940U, 0x1941U, 0x1943U, 0x1944U, 0x1945U, 0x1947U};
    const uint32_t cr = vpuRd(VW_APPS, 0);
    int rc = (cr & 1U) || !(cr & 0x400U) ? PDX_DENIED : 0;
    unsigned own = 0;
    for (uint32_t i = 0; !rc && i < 105U; ++i) {
        const uint32_t m = vpuRd(VW_APPS, 0x800U + 4U * i);
        if (!(m >> 31)) continue;
        for (unsigned k = 0; k < 6U; ++k) if (!((m ^ ids[k]) & ~(m >> 16) & 0x7fffU)) {
            const uint32_t r = vpuRd(VW_APPS, 0xc00U + 4U * i), n = r & 255U;
            if (!pdx_reserved(0, i) || !pdx_reserved(1, n) || ((r >> 16) & 3U) || vpuRd(VW_APPS, 0x80000U + 0x1000U * n) != 0x21U ||
                vpuRd(VW_APPS, 0x80020U + 0x1000U * n) != static_cast<uint32_t>(gTabPa)) rc = PDX_DENIED;
            ++own;
        }
    }
    sm8550_apps_smmu_unlock();
    if (rc) vpuLog("not isolated cr0=%x own=%u\n", cr, own);
    return rc;
}
static struct pdx_vpu_pte_track gPteTrack;
extern "C" void pdx_vpu_pte_note(int64_t delta, int reset_mode) {
    if (reset_mode == 1) pdx_vpu_pte_note_built(&gPteTrack, 1);
    else if (reset_mode == 2) pdx_vpu_pte_note_built(&gPteTrack, 0);
    else if (reset_mode == 3) pdx_vpu_pte_note_dirty(&gPteTrack);
    else if (delta > 0) pdx_vpu_pte_note_map(&gPteTrack, static_cast<uint64_t>(delta));
    else if (delta < 0) pdx_vpu_pte_note_unmap(&gPteTrack, static_cast<uint64_t>(-delta));
}
static int emptyTables(void *) {            // the bank must have no page in it when the core leaves reset
#if PDX_VPU_FASTWAKE
    if (pdx_vpu_pte_can_fast_empty(&gPteTrack)) {
        gPteTrack.fast_empty_hits++;
        return gPteTrack.mapped_pages ? PDX_DENIED : 0;
    }
#endif
    gPteTrack.full_scans++;
    const uint64_t *leaf = reinterpret_cast<uint64_t *>(gTabVa) + 5U * 512U;
    unsigned mapped = 0;
    for (unsigned i = 0; i < 1792U * 512U; ++i) mapped += leaf[i] != 0;
    vpuLog("before reset release: mapped pages=%u isolated=%d gfsr=%x\n", mapped, !blocked(nullptr), vpuRd(VW_APPS, 0x48U));
    return mapped ? PDX_DENIED : 0;
}
static int cleanCache(const void *a, uint32_t n) {
    for (uintptr_t x = reinterpret_cast<uintptr_t>(a) & ~63UL; x < reinterpret_cast<uintptr_t>(a) + n; x += 64U) __asm__ volatile("dc civac, %0" :: "r"(x) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");
    return 0;
}
static int fence(void *) {                  // after PAS shutdown: take the root away and see that nothing came through afterwards
    IOSleep(2);
    if (!sm8550_apps_smmu_lock || !sm8550_apps_smmu_lock()) return PDX_DIRTY;
    int rc = 0;
    if (gBankOn && pdx_reserved(1, gTicket.cb)) {
        const uint32_t cb = 0x80000U + 0x1000U * gTicket.cb, was = vpuRd(VW_APPS, cb + 0x58U);
        volatile uint64_t *root = reinterpret_cast<volatile uint64_t *>(gTabVa);
        for (unsigned i = 0; i < 4U; ++i) root[i] = 0;
        cleanCache(const_cast<uint64_t *>(root), 32U);
        const bool sync = flushBank(cb);
        IODelay(500);
        const uint32_t now = vpuRd(VW_APPS, cb + 0x58U), g = vpuRd(VW_APPS, 0x48U);
        rc = !sync || ((was | now) & 0x800001feU) || g ? PDX_DIRTY : 0;
        vpuLog("fence rc=%d sync=%d fsr=%x->%x far=%x_%x gfsr=%x root=0\n", rc, sync, was, now, vpuRd(VW_APPS, cb + 0x64U), vpuRd(VW_APPS, cb + 0x60U), g);
        gFenced = !rc;
    }
    sm8550_apps_smmu_unlock();
    return rc;
}

static int transition(void *, const struct pdx_resource *r, int undo) {
    int rc = 0;
    switch (r->stage) {
    case CONTROL_GDSC: rc = gdsc(0x4cU, !undo); break;
    case AXI_RESET:
        if (undo) break;
        IOSleep(1);                         // __reset_ahb2axi_bridge
        rc = sony_shared_gcc_update(0x32018U, 0, 4U);
        IODelay(1000);
        rc |= sony_shared_gcc_update(0x32018U, 4U, 0);
        vpuLog("axi reset rc=%d %x\n", rc, vpuRd(VW_GCC, 0x32018U));
        break;
    case AXI:
        rc = sony_shared_gcc_update(0x32018U, undo ? 1U : 0, undo ? 0 : 1U);
        if (!rc && !undo && !poll(VW_GCC, 0x32018U, 0x80000001U, 1U, 500U)) rc = PDX_IO;
        vpuLog("axi %s rc=%d %x\n", undo ? "off" : "on", rc, vpuRd(VW_GCC, 0x32018U));
        break;
    case CORE_BRANCH:
        if (undo) controllerQuiet();
        rc = branch(0x8064U, !undo);
        break;
    case CODEC: rc = gdsc(0xa4U, !undo); break;
    case CODEC_BRANCH: rc = branch(0x80b8U, !undo); break;
    case CLOCKS:
        if (undo) {
            if (gClocks) codecQuiet();
            gClocks = false;
            rc = source(0);
            const int e = pll(false);
            if (!rc) rc = e;
        } else {
            rc = pll(true);
            if (!rc) rc = source(0x101U);
            if (!rc) {
                gClocks = true;
                wr(VW_VIDEO, 0xb0088U, vpuRd(VW_VIDEO, 0xb0088U) & ~0x11U);     // qcom,reg-presets
                vpuLog("core id=%x %x preset=%x power=%x\n", vpuRd(VW_VIDEO, 0xb0000U), vpuRd(VW_VIDEO, 0xb0004U), vpuRd(VW_VIDEO, 0xb0088U), vpuRd(VW_VIDEO, 0xb0080U));
            }
        }
        break;
    case DOMAINS:
        if (!sm8550_apps_smmu_lock || !sm8550_apps_smmu_lock()) return PDX_DENIED;
        rc = pdx_reserved(1, gTicket.cb) ? bank(gTicket.cb, !undo) : PDX_DENIED;
        sm8550_apps_smmu_unlock();
        break;
    default: break;
    }
    return rc ? PDX_IO : 0;
}

// ---- secure world ----
static int tzLock(void *, int on) {
    if (on) pdx_scm_enter(); else pdx_scm_exit();
    return 0;
}
extern "C" int pdx_vpu_protect(void) {      // msm_video.ko __protect_cp_mem; the values are the module's (0, 0x25800000, 0x1000000, 0x24800000)
    uint64_t s = ~0ULL;
    const int64_t r = vpuSmc(0x42000c08U, 4, 0, 0x25800000U, 0x01000000U, 0x24800000U, &s);
    vpuLog("mem protect rc=%lld status=%llx\n", r, s);
    return r || s ? PDX_IO : 0;
}

// ---- remaining policy ----
static uint64_t gEpoch = 1;
static unsigned gArmed;
static int yes(void *, uint64_t e) {return e == gEpoch ? 0 : PDX_DENIED;}
static int cfgPermit(void *, uint32_t pa, uint32_t n) {return n == 4U && (pa == 0xabf8050U || pa == 0xabf80a8U) && vpuBusUp() ? 0 : PDX_DENIED;}
static int cfgWindow(void *, uint32_t pa, unsigned n) {return n == 4U && pa >= gVpuWin[VW_ALIAS].pa && vpuWindow(VW_ALIAS) ? 0 : PDX_DENIED;}
static int writers(void *, uint64_t e, uint32_t) {return yes(nullptr, e);}
static int icc(void *, const struct pdx_opp *, uint32_t, uint32_t) {return 0;}
static int irqOk(void *, unsigned id, uint64_t route) {return id == 206U && !route ? 0 : PDX_DENIED;}
static int pasOk(void *, unsigned id, uint64_t pa, uint32_t n) {return id == 9U && n == 8192U && pa >= 0xd05c0000U && pa < 0xd0600000U ? 0 : PDX_DENIED;}
static int fabric(void *, uint64_t, int, uint32_t, uint32_t *) {return 0;}
static int budget(void *, uint32_t, uint64_t *, uint64_t *) {return 0;}
static int permit(void *, unsigned level) {return level == 7U || (level && level <= gArmed) ? 0 : PDX_DENIED;}
static int unverified(void *, const uint8_t *, uint32_t, const uint8_t *) {return PDX_DENIED;}
static int noClean(void *, const void *, uint32_t) {return PDX_DENIED;}
static int noLease(void *, enum pdx_lease_op, struct pdx_ticket *) {return PDX_DENIED;}
static int sync(void *, int) {__asm__ volatile("dsb sy" ::: "memory"); return 0;}
static int off(void *) {
    const uint32_t axi = vpuRd(VW_GCC, 0x32018U);
    for (auto &u : gUse) if (u.bytes) return PDX_DIRTY;
    if (gHeapBytes) return PDX_DIRTY;
    vpuLog("off heap=0 peak=%x\n", gHeapPeak);
    return gBus || gPll || gClocks || (axi & 5U) ? PDX_DIRTY : 0;
}
static int caps(void *, const uint8_t *v, uint32_t n, uint32_t *mask) {     // the version gate; the codecs come from pdx_hfi_discover
    vpuLog("version bytes=%u\n", n);
    *mask = v && n ? 6U : 0;
    return v && n ? 0 : PDX_DENIED;
}
static void wait(void *, unsigned us) {if (us >= 1000U) IOSleep((us + 999U) / 1000U); else IODelay(us);}
static int attest(void *, const struct pdx_owner *o) {
    return o->tables.phys == gTabPa && o->pool.addr == gPoolPa && o->pool.bytes == kPool && o->w[APPS].va == vpuWindow(VW_APPS) ? 0 : PDX_DENIED;
}
extern "C" void pdx_vpu_ticket(const struct pdx_ticket *t) {gTicket = *t;}

/* The firmware area is mapped only while it is filled: once the secure world owns it, a speculative read through a normal mapping would
 * be a bus error (Linux drops its mapping before auth_and_reset too). */
extern "C" uint8_t *pdx_vpu_pil(int on) {
    static IOMemoryMap *map;
    if (!on) {
        __asm__ volatile("dsb sy" ::: "memory");
        if (map) map->release();
        map = nullptr;
        return nullptr;
    }
    if (map) return nullptr;
    IODeviceMemory *m = IODeviceMemory::withRange(kVpuPil, kVpuPilBytes);
    map = m ? m->map(kIOMapAnywhere | kIOMapWriteCombineCache) : nullptr;
    if (m) m->release();
    return map ? reinterpret_cast<uint8_t *>(map->getVirtualAddress()) : nullptr;
}
static bool gAuto = true;                // clients may bring the core up; "VPU AUTO 0" stops that
extern "C" int pdx_vpu_arm(unsigned level) {return vpuArm(level);}
extern "C" int pdx_vpu_auto(void) {return __atomic_load_n(&gAuto,__ATOMIC_ACQUIRE) ? vpuArm(6) : PDX_DENIED;}
extern "C" int pdx_vpu_off(void) {return !__atomic_load_n(&gAuto,__ATOMIC_ACQUIRE);}      // VPU AUTO 0: nobody is given the plugin and the camera goes back to 720p
void vpuAuto(bool on) {__atomic_store_n(&gAuto,on,__ATOMIC_RELEASE);}
int vpuArm(unsigned level) {
    static bool installed;
    if (level > 6U) return -22;
    if (!level || installed) {gArmed = level; return 0;}
    static struct pdx_target target;
    static struct pdx_owner o;
    const uint8_t *fw = nullptr;
    uint32_t length = 0;
    int rc = vpuFirmware(&fw, &length);
    if (rc) return rc;
    rc = lowMemory();
    if (rc) return rc;
    uint8_t *pil = pdx_vpu_pil(1);          // only its address, for the overlap checks
    if (!pil) {vpuLog("no firmware mapping\n"); return -12;}
    if (!vpuWindow(VW_APPS) || !vpuWindow(VW_VIDEO) || !vpuWindow(VW_GCC) || !vpuWindow(VW_VCC) || !vpuWindow(VW_ALIAS)) {vpuLog("window missing\n"); return -12;}
    memset(&target, 0, sizeof(target));
    target.apps = vpuWindow(VW_APPS);
    target.epoch = gEpoch;
    for (unsigned i = 6; i < 66U; ++i) target.banks[i] = 1;             // never 0-5, the camera's 66, or 67-69
    for (unsigned i = 14; i < 104U; ++i) target.slots[i] = 1;           // 12 and 13 stay with the camera
    target.mmcx = 64;
    target.mxc = 128;
    target.core_hz = 240000000;
    target.exclusive = yes; target.scm_writers = writers; target.writers = writers; target.cfg_permit = cfgPermit; target.cfg_window = cfgWindow;
    target.icc_ok = icc; target.irq_ok = irqOk; target.pas_ok = pasOk; target.fabric = fabric; target.budget = budget;
    memset(&o, 0, sizeof(o));
    o.ctx = &target;
    o.w[APPS] = {vpuWindow(VW_APPS), 0x15000000U, 0x100000U};
    o.w[VIDEO] = {vpuWindow(VW_VIDEO), 0xaa00000U, 0xf0000U};
    o.w[GCC] = {vpuWindow(VW_GCC), 0x100000U, 0x1f4200U};
    o.w[VIDEOCC] = {vpuWindow(VW_VCC), 0xaaf0000U, 0x10000U};
    o.w[CTL_GDSC] = {vpuWindow(VW_ALIAS) + 0x4cU / 4U, 0xabf804cU, 8U};
    o.w[VC_GDSC] = {vpuWindow(VW_ALIAS) + 0xa4U / 4U, 0xabf80a4U, 8U};
    o.blocked = blocked; o.permit = permit; o.tz_lock = tzLock; o.transition = transition; o.sync = sync; o.fence = fence; o.off = off;
    o.caps = caps; o.wait = wait; o.dma.pin = pin; o.dma.unpin = unpin; o.context_ok = contextOk; o.attest = attest; o.empty = emptyTables;
    o.lease = noLease; o.verified = unverified; o.clean = noClean;      // replaced by pdx_target_install
    o.tables = {gTabPa, reinterpret_cast<uintptr_t>(gTabVa), PDX_TABLE_BYTES};
    o.pool = {gPoolPa, kPool};
    o.fw = fw; o.fw_len = length; o.pil = pil; o.ceiling = 6;
    rc = pdx_target_install(&o);
    (void)pdx_vpu_pil(0);
    vpuLog("install rc=%d tables=%llx pool=%llx\n", rc, gTabPa, gPoolPa);
    if (!rc) {installed = true; gArmed = level;}
    return rc;
}
