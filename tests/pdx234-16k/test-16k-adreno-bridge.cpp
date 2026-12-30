/* SPDX-License-Identifier: MIT */
/* Host unit tests for the PDX234 16 KiB CPU <-> 4 KiB GPU/SMMU Adreno 740 hybrid bridge.
 * Compiles and executes real production NativeAdrenoPool.cpp, NativeAdrenoMemory.cpp,
 * and the pmap/WIMG functions of NativeAdrenoCpu.cpp under simulated PAGE_SIZE=16384,
 * PAGE_MASK=16383, PAGE_SHIFT=14 (and also supports 4096/4095/12 for 4K parity). */

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <vector>

#ifndef SIM_PAGE_SIZE
#define SIM_PAGE_SIZE 16384
#define SIM_PAGE_SHIFT 14
#endif
#define PAGE_SIZE SIM_PAGE_SIZE
#define PAGE_SHIFT SIM_PAGE_SHIFT
#define PAGE_MASK (PAGE_SIZE - 1)

#define CHECK(expr) do { \
    if (!(expr)) { \
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
        std::abort(); \
    } \
} while (0)

#include "NativeAdrenoMemory.h"
#include "NativeAdrenoPool.h"

/* Bring in test-fixture hooks declared in host_16k_shim/IOKit/IOLib.h */
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <vm/memory_types.h>

/* Production pmap functions sliced directly from drivers/adreno740/NativeAdrenoCpu.cpp */
extern bool NativeAdrenoPagesUncached(const NativeAdrenoPhysicalSpan *, size_t);
extern IOReturn NativeAdrenoSetPagesCacheMode(const NativeAdrenoPhysicalSpan *, size_t, bool);
extern IOReturn NativeAdrenoReassertWriteCombined(const NativeAdrenoPhysicalSpan *, size_t, uint32_t *);
extern "C" volatile uint64_t native_adreno_cache_stats[5];
extern "C" volatile uint32_t native_adreno_free_user_mapped[2];

/* Recorded pmap/WIMG & user-mapping calls from the real production code */
struct PmapSetCall { ppnum_t pn; unsigned attr; };
static std::vector<PmapSetCall> gPmapSetCalls;
static std::vector<ppnum_t> gPmapQueryCalls;
static std::vector<ppnum_t> gUserMapCalls;
static std::map<ppnum_t, unsigned> gPmapAttrTable;
static bool gReportUserMapped = false;
static uint64_t gReportedUserVa = 0;

extern "C" void pmap_set_cache_attributes(ppnum_t pn, unsigned int cacheattr)
{
    gPmapSetCalls.push_back({pn, cacheattr});
    gPmapAttrTable[pn] = cacheattr;
}

extern "C" unsigned int pmap_cache_attributes(ppnum_t pn)
{
    gPmapQueryCalls.push_back(pn);
    auto it = gPmapAttrTable.find(pn);
    return it == gPmapAttrTable.end() ? VM_WIMG_USE_DEFAULT : it->second;
}

extern "C" unsigned int native_pmap_user_mappings(ppnum_t pn, void **first_pmap, uint64_t *first_va, char *first_name)
{
    gUserMapCalls.push_back(pn);
    if (first_pmap) *first_pmap = nullptr;
    if (first_va) *first_va = gReportUserMapped ? gReportedUserVa : 0;
    if (first_name) first_name[0] = 0;
    return gReportUserMapped ? 1u : 0u;
}

extern "C" boolean_t PE_parse_boot_argn(const char *name, void *out, int)
{
    if (!std::strcmp(name, "gpu-pool")) {
        *static_cast<uint32_t *>(out) = 2;
        return 1;
    }
    return 0;
}

extern "C" int proc_selfpid(void) { return 42; }

IOReturn NativeAdrenoQueryCpu4K(NativeAdrenoCpuState *out)
{
    if (!out) return kIOReturnBadArgument;
    *out = {};
    out->tcr = (PAGE_SIZE == 16384) ? UINT64_C(0x226519a511) : UINT64_C(0x0000008000000019);
    out->sctlr = 1;
    out->ttbr1 = UINT64_C(0x980000000);
    out->kernel_page_bytes = PAGE_SIZE;
    out->kernel_map_page_bytes = PAGE_SIZE;
    return kIOReturnSuccess;
}

static unsigned gMaintainOwnedCalls = 0;
static size_t gLastMaintainOwnedBytes = 0;
IOReturn NativeAdrenoMaintainOwnedPages(void *mapping, size_t bytes, NativeAdrenoCacheOperation)
{
    CHECK(mapping != nullptr);
    CHECK(bytes > 0 && ((reinterpret_cast<uintptr_t>(mapping) | bytes) & 4095) == 0);
    ++gMaintainOwnedCalls;
    gLastMaintainOwnedBytes = bytes;
    return kIOReturnSuccess;
}

static unsigned gMaintainPhysCalls = 0;
IOReturn NativeAdrenoMaintainPhysicalPages(uint64_t physical, size_t bytes, NativeAdrenoCacheOperation)
{
    CHECK(physical != 0 && bytes > 0 && ((physical | bytes) & 4095) == 0);
    ++gMaintainPhysCalls;
    return kIOReturnSuccess;
}

IOReturn NativeAdrenoMaintainPhysicalSpans(const NativeAdrenoPhysicalSpan *spans, size_t count, size_t offset, size_t bytes, NativeAdrenoCacheOperation)
{
    CHECK(spans && count && bytes && ((offset | bytes) & 4095) == 0);
    return kIOReturnSuccess;
}

void NativeAdrenoNotePhase(unsigned, size_t) {}

static unsigned gPoolScrubs = 0;
static unsigned gPoolDrops = 0;
void *NativeAdrenoPoolMapRange(uint64_t physical, size_t bytes, void **owner)
{
    if (!owner || !physical || !bytes || ((physical | bytes) & PAGE_MASK)) return nullptr;
    void *mem = nullptr;
    if (posix_memalign(&mem, PAGE_SIZE, bytes) != 0) return nullptr;
    std::memset(mem, 0xa5, bytes);
    *owner = mem;
    return mem;
}

IOReturn NativeAdrenoPoolScrub(void *mapping, size_t bytes, bool drop_lines)
{
    if (!mapping || !bytes || ((reinterpret_cast<uintptr_t>(mapping) | bytes) & PAGE_MASK))
        return kIOReturnBadArgument;
    ++gPoolScrubs;
    if (drop_lines) ++gPoolDrops;
    std::memset(mapping, 0, bytes);
    return kIOReturnSuccess;
}

/* Exact BoCpuMap span-to-IOAddressRange validation from NativeAdrenoPublish.cpp:881-890 */
struct HostAddressRange { uint64_t address; uint64_t length; };
static bool buildBoCpuMapRanges(const NativeAdrenoPhysicalSpan *spans, size_t count, std::vector<HostAddressRange> &out)
{
    out.clear();
    if (!spans || !count) return false;
    for (size_t i = 0; i < count; ++i) {
        const uint64_t phys = spans[i].physical, span_bytes = spans[i].bytes;
        if (!span_bytes || (phys & PAGE_MASK) || (i + 1 < count && (span_bytes & PAGE_MASK)) ||
            span_bytes > UINT64_MAX - PAGE_MASK) {
            return false;
        }
        out.push_back({phys, (span_bytes + PAGE_MASK) & ~uint64_t(PAGE_MASK)});
    }
    return true;
}

/* Exact granule check from NativeAdrenoCpu.cpp:66-70 */
static bool checkGranule(uint64_t tcr, uint64_t page_bytes, uint64_t map_page_bytes, uint64_t sctlr, uint64_t ttbr1)
{
    const uint64_t tg0 = (tcr >> 14) & 3, tg1 = (tcr >> 30) & 3;
    const bool granule_ok = (PAGE_SIZE == 4096 && tg0 == 0 && tg1 == 2) ||
                            (PAGE_SIZE == 16384 && tg0 == 2 && tg1 == 1);
    return granule_ok && page_bytes == PAGE_SIZE && map_page_bytes == PAGE_SIZE &&
           (sctlr & 1) && (ttbr1 & UINT64_C(0x0000fffffffff000));
}

static uint64_t countGpu4kPtes(const NativeAdrenoMemory &mem)
{
    uint64_t total_bytes = 0, ptes = 0;
    for (size_t i = 0; i < mem.spanCount(); ++i) {
        const auto &sp = mem.spans()[i];
        CHECK(sp.offset == total_bytes);
        CHECK(sp.physical != 0 && (sp.physical & 4095) == 0);
        CHECK(sp.bytes > 0 && (sp.bytes & 4095) == 0);
        total_bytes += sp.bytes;
        ptes += sp.bytes / 4096;
    }
    CHECK(total_bytes == mem.bytes());
    return ptes;
}

static void testGranuleCheck()
{
    const uint64_t tcr16k = UINT64_C(0x226519a511); /* exact Phase 0.5 TCR_EL1_BOOT: T0SZ=17, TG0=2, T1SZ=25, TG1=1 */
    const uint64_t tcr4k = (UINT64_C(0) << 14) | (UINT64_C(2) << 30) | 17u | (25u << 16);
    if (PAGE_SIZE == 16384) {
        CHECK(checkGranule(tcr16k, 16384, 16384, 1, UINT64_C(0x980000000)));
        CHECK(!checkGranule(tcr4k, 16384, 16384, 1, UINT64_C(0x980000000)));
        CHECK(!checkGranule(tcr16k, 4096, 16384, 1, UINT64_C(0x980000000)));
        CHECK(!checkGranule(tcr16k, 16384, 4096, 1, UINT64_C(0x980000000)));
    } else {
        CHECK(checkGranule(tcr4k, 4096, 4096, 1, UINT64_C(0x980000000)));
        CHECK(!checkGranule(tcr16k, 4096, 4096, 1, UINT64_C(0x980000000)));
    }
    std::printf("  [PASS] testGranuleCheck (PAGE_SIZE=%u)\n", (unsigned)PAGE_SIZE);
}

static void testPool16kGranularityAndIsolation()
{
    /* Kernel DRAM window: [0x980000000, 0xAB0000000); pool outside DRAM: [0x8c0000000, 0x8c0040000) (256 KiB = 16 x 16K pages) */
    gPhysBase = UINT64_C(0x980000000);
    gPhysSize = UINT64_C(0x130000000);

    const uint64_t poolBase = UINT64_C(0x8c0000000);
    const uint64_t poolBytes = 16u * PAGE_SIZE;

    /* Reject unaligned base or size when PAGE_SIZE == 16384 */
    if (PAGE_SIZE == 16384) {
        CHECK(native_adreno_pool_add(poolBase + 4096, poolBytes) == kIOReturnBadArgument);
        CHECK(native_adreno_pool_add(poolBase, 4096) == kIOReturnBadArgument);
    }
    /* Reject overlap with kernel DRAM */
    CHECK(native_adreno_pool_add(gPhysBase, poolBytes) == kIOReturnNotPermitted);

    /* Register valid 16K-aligned pool range */
    CHECK(native_adreno_pool_add(poolBase, poolBytes) == kIOReturnSuccess);
    CHECK(native_adreno_pool_state[0] == 1);
    CHECK(native_adreno_pool_state[1] == (uint32_t)(poolBytes >> 10));
    CHECK(native_adreno_pool_state[2] == (uint32_t)(poolBytes >> 10));

    /* Allocate 4 distinct small 4 KiB BOs: each MUST receive its own distinct PAGE_SIZE-aligned frame (zero cross-BO sharing) */
    NativeAdrenoPoolGrant *grants[4] = {};
    std::set<uint64_t> cpuFrames;
    for (int i = 0; i < 4; ++i) {
        CHECK(NativeAdrenoPoolAllocate(4096, UINT64_C(1) << 40, true, &grants[i]) == kIOReturnSuccess);
        CHECK(grants[i] != nullptr);
        CHECK(grants[i]->count == 1);
        CHECK(grants[i]->bytes == PAGE_SIZE);
        const auto &run = grants[i]->runs[0];
        CHECK((run.physical & PAGE_MASK) == 0);
        CHECK(run.bytes == PAGE_SIZE);
        CHECK(cpuFrames.insert(run.physical).second); /* distinct CPU frame! */
        /* Verify zero-filled across full PAGE_SIZE */
        const auto *buf = static_cast<const uint8_t *>(run.mapping);
        for (size_t k = 0; k < PAGE_SIZE; k += 256) CHECK(buf[k] == 0);
        /* Dirty it to verify zero-scrub on reuse */
        std::memset(run.mapping, 0x5c + i, PAGE_SIZE);
        NativeAdrenoPoolNoteView(grants[i], true);
    }
    CHECK(native_adreno_pool_state[4] == 4);
    CHECK(native_adreno_pool_state[5] == (uint32_t)((4u * PAGE_SIZE) >> 10));
    CHECK(native_adreno_pool_state[2] == (uint32_t)((12u * PAGE_SIZE) >> 10));

    /* Free alternating grants to create fragmentation, then allocate a 20 KiB BO (needs 2 x 16K = 32 KiB) */
    NativeAdrenoPoolRelease(grants[0]);
    NativeAdrenoPoolRelease(grants[2]);
    CHECK(native_adreno_pool_state[4] == 2);

    NativeAdrenoPoolGrant *g20k = nullptr;
    const unsigned dropsBefore = gPoolDrops;
    CHECK(NativeAdrenoPoolAllocate(20480, UINT64_C(1) << 40, true, &g20k) == kIOReturnSuccess);
    CHECK(g20k->bytes == ((20480u + PAGE_MASK) & ~size_t(PAGE_MASK)));
    for (uint32_t i = 0; i < g20k->count; ++i) {
        CHECK((g20k->runs[i].physical & PAGE_MASK) == 0);
        CHECK((g20k->runs[i].bytes & PAGE_MASK) == 0);
        const auto *buf = static_cast<const uint8_t *>(g20k->runs[i].mapping);
        for (size_t k = 0; k < g20k->runs[i].bytes; k += 512) CHECK(buf[k] == 0);
    }

    /* Release everything and confirm full pool recovery + viewed reuse drop_lines */
    NativeAdrenoPoolRelease(g20k);
    NativeAdrenoPoolRelease(grants[1]);
    NativeAdrenoPoolRelease(grants[3]);
    CHECK(native_adreno_pool_state[4] == 0);
    CHECK(native_adreno_pool_state[5] == 0);
    CHECK(native_adreno_pool_state[2] == (uint32_t)(poolBytes >> 10));

    /* Re-allocate the entire pool to prove previously viewed frames get drop_lines scrub + zeroing */
    NativeAdrenoPoolGrant *all = nullptr;
    CHECK(NativeAdrenoPoolAllocate(poolBytes, UINT64_C(1) << 40, true, &all) == kIOReturnSuccess);
    CHECK(gPoolDrops > dropsBefore);
    for (uint32_t i = 0; i < all->count; ++i) {
        const auto *buf = static_cast<const uint8_t *>(all->runs[i].mapping);
        for (size_t k = 0; k < all->runs[i].bytes; k += 512) CHECK(buf[k] == 0);
    }
    NativeAdrenoPoolRelease(all);
    CHECK(native_adreno_pool_state[2] == (uint32_t)(poolBytes >> 10));

    /* Verify NativeAdrenoPoolContains works across full 16K range */
    CHECK(NativeAdrenoPoolContains(poolBase + poolBytes - 4096, 4096));
    CHECK(!NativeAdrenoPoolContains(poolBase + poolBytes, 4096));
    std::printf("  [PASS] testPool16kGranularityAndIsolation (PAGE_SIZE=%u)\n", (unsigned)PAGE_SIZE);
}

static void testMemorySmallAndMultiPageBos()
{
    gPhysBase = UINT64_C(0x980000000);
    gPhysSize = UINT64_C(0x130000000);
    hostFixtureReset(UINT64_C(0x9c0000000), /*scattered=*/false);

    /* 1. Small 4 KiB internal GPU buffers (fence_bytes=0x1000, pwrup_mem_=0x1000) via allocate() */
    NativeAdrenoMemory fenceMem, pwrupMem;
    CHECK(fenceMem.allocate(4096, 40, true, 4096) == kIOReturnSuccess);
    CHECK(pwrupMem.allocate(4096, 40, true, 4096) == kIOReturnSuccess);
    CHECK(fenceMem.bytes() == 4096);
    CHECK(pwrupMem.bytes() == 4096);
    CHECK(fenceMem.descriptor()->getLength() == PAGE_SIZE);
    CHECK(pwrupMem.descriptor()->getLength() == PAGE_SIZE);
    CHECK(countGpu4kPtes(fenceMem) == 1);
    CHECK(countGpu4kPtes(pwrupMem) == 1);
    CHECK((fenceMem.spans()[0].physical & PAGE_MASK) == 0);
    CHECK((pwrupMem.spans()[0].physical & PAGE_MASK) == 0);
    CHECK(fenceMem.spans()[0].physical != pwrupMem.spans()[0].physical);
    CHECK(std::llabs((long long)(pwrupMem.spans()[0].physical - fenceMem.spans()[0].physical)) >= (long long)PAGE_SIZE);
    CHECK(gLastMaintainOwnedBytes == PAGE_SIZE);

    /* Verify BoCpuMap ranges for 4 KiB BO are 16K-aligned */
    std::vector<HostAddressRange> ranges;
    CHECK(buildBoCpuMapRanges(fenceMem.spans(), fenceMem.spanCount(), ranges));
    CHECK(ranges.size() == 1);
    CHECK((ranges[0].address & PAGE_MASK) == 0 && ranges[0].length == PAGE_SIZE);

    /* Verify native_pmap_user_mappings passes exact (pa >> PAGE_SHIFT), NOT (pa >> 12)! */
    gUserMapCalls.clear();
    gReportUserMapped = true;
    gReportedUserVa = UINT64_C(0x123450000);
    const uint64_t fencePa = fenceMem.spans()[0].physical;
    CHECK(fenceMem.release() == kIOReturnSuccess);
    CHECK(gUserMapCalls.size() == 1);
    CHECK(gUserMapCalls[0] == (ppnum_t)(fencePa >> PAGE_SHIFT));
    if (PAGE_SIZE == 16384) CHECK(gUserMapCalls[0] != (ppnum_t)(fencePa >> 12));
    CHECK(native_adreno_free_user_mapped[1] == (uint32_t)(gReportedUserVa >> PAGE_SHIFT));
    gReportUserMapped = false;
    CHECK(pwrupMem.release() == kIOReturnSuccess);

    /* 2. Scattered 20 KiB BO via allocateSystem (descriptor path: write_combined=false so pool is skipped) */
    hostFixtureReset(UINT64_C(0x9d0000000), /*scattered=*/true);
    NativeAdrenoSystemPages prep{};
    CHECK(NativeAdrenoMemory::prepareSystem(20480, false, &prep, 40, false) == kIOReturnSuccess);
    CHECK(prep.descriptor != nullptr && prep.grant == nullptr);
    CHECK(prep.bytes == 20480);
    CHECK(prep.descriptor->getLength() == ((20480u + PAGE_MASK) & ~size_t(PAGE_MASK)));

    NativeAdrenoMemory sysBo;
    CHECK(sysBo.allocateSystem(20480, 40, 20480, false, &prep, false) == kIOReturnSuccess);
    CHECK(sysBo.bytes() == 20480);
    CHECK(countGpu4kPtes(sysBo) == 5); /* exact 5 x 4K GPU PTEs */
    if (PAGE_SIZE == 16384) {
        CHECK(sysBo.spanCount() == 2);
        CHECK(sysBo.spans()[0].offset == 0 && sysBo.spans()[0].bytes == 16384 && (sysBo.spans()[0].physical & PAGE_MASK) == 0);
        CHECK(sysBo.spans()[1].offset == 16384 && sysBo.spans()[1].bytes == 4096 && (sysBo.spans()[1].physical & PAGE_MASK) == 0);
    }
    CHECK(buildBoCpuMapRanges(sysBo.spans(), sysBo.spanCount(), ranges));
    uint64_t mappedCpuBytes = 0;
    for (const auto &r : ranges) {
        CHECK((r.address & PAGE_MASK) == 0);
        CHECK((r.length & PAGE_MASK) == 0);
        mappedCpuBytes += r.length;
    }
    CHECK(mappedCpuBytes == ((20480u + PAGE_MASK) & ~size_t(PAGE_MASK)));
    CHECK(sysBo.release() == kIOReturnSuccess);

    /* 3. Small 4 KiB & 20 KiB BOs via allocateSystem (pool path: write_combined=true) */
    NativeAdrenoMemory poolBo4k, poolBo20k;
    CHECK(poolBo4k.allocateSystem(4096, 40, 4096, true, nullptr, true) == kIOReturnSuccess);
    CHECK(poolBo4k.poolGrant() != nullptr);
    CHECK(poolBo4k.bytes() == 4096);
    CHECK(poolBo4k.poolGrant()->bytes == PAGE_SIZE);
    CHECK(countGpu4kPtes(poolBo4k) == 1);
    CHECK((poolBo4k.spans()[0].physical & PAGE_MASK) == 0);
    CHECK(poolBo4k.spans()[0].bytes == 4096);

    CHECK(poolBo20k.allocateSystem(20480, 40, 20480, true, nullptr, true) == kIOReturnSuccess);
    CHECK(poolBo20k.poolGrant() != nullptr);
    CHECK(poolBo20k.bytes() == 20480);
    CHECK(poolBo20k.poolGrant()->bytes == ((20480u + PAGE_MASK) & ~size_t(PAGE_MASK)));
    CHECK(countGpu4kPtes(poolBo20k) == 5);
    CHECK(poolBo4k.release() == kIOReturnSuccess);
    CHECK(poolBo20k.release() == kIOReturnSuccess);

    /* 4. Reject misaligned spans in BoCpuMap */
    if (PAGE_SIZE == 16384) {
        NativeAdrenoPhysicalSpan badPhys = {0, UINT64_C(0x9c0001000), 16384};
        CHECK(!buildBoCpuMapRanges(&badPhys, 1, ranges));
        NativeAdrenoPhysicalSpan badMid[2] = {
            {0, UINT64_C(0x9c0000000), 4096},
            {4096, UINT64_C(0x9c0004000), 4096},
        };
        CHECK(!buildBoCpuMapRanges(badMid, 2, ranges));
    }

    CHECK(hostFixtureLiveCount() == 0);
    std::printf("  [PASS] testMemorySmallAndMultiPageBos (PAGE_SIZE=%u)\n", (unsigned)PAGE_SIZE);
}

static void testPmapPfnMathNo4xOverflow()
{
    gPhysBase = UINT64_C(0x980000000);
    gPhysSize = UINT64_C(0x130000000);
    gPmapSetCalls.clear();
    gPmapQueryCalls.clear();
    gPmapAttrTable.clear();
    native_adreno_cache_stats[4] = 0;

    /* High physical address above 32 GiB where (pa >> 12) would overflow 4x vs (pa >> 14) */
    const uint64_t pa0 = UINT64_C(0x9c0000000);
    const uint64_t pa1 = UINT64_C(0x9c0080000);
    NativeAdrenoPhysicalSpan spans[2] = {
        {0, pa0, PAGE_SIZE},
        {PAGE_SIZE, pa1, 4096}, /* tail span < 16K backed by exclusively owned 16K page */
    };

    CHECK(NativeAdrenoSetPagesCacheMode(spans, 2, true) == kIOReturnSuccess);
    CHECK(gPmapSetCalls.size() == 2);
    CHECK(gPmapSetCalls[0].pn == (ppnum_t)(pa0 >> PAGE_SHIFT) && gPmapSetCalls[0].attr == VM_WIMG_WCOMB);
    CHECK(gPmapSetCalls[1].pn == (ppnum_t)(pa1 >> PAGE_SHIFT) && gPmapSetCalls[1].attr == VM_WIMG_WCOMB);
    if (PAGE_SIZE == 16384) {
        CHECK(gPmapSetCalls[0].pn == 0x270000u);
        CHECK(gPmapSetCalls[0].pn != (ppnum_t)(pa0 >> 12));
    }
    CHECK(native_adreno_cache_stats[4] == 2);

    /* Query uncached on aligned (4K) and sub-16K imported 4K slice inside pa0 (16K) */
    gPmapQueryCalls.clear();
    NativeAdrenoPhysicalSpan subImport = {0, (PAGE_SIZE > 4096) ? (pa0 + 4096) : pa0, 4096};
    CHECK(NativeAdrenoPagesUncached(&subImport, 1) == true);
    CHECK(gPmapQueryCalls.size() == 1);
    CHECK(gPmapQueryCalls[0] == (ppnum_t)(pa0 >> PAGE_SHIFT));

    /* Flip pa1 back to default and verify ReassertWriteCombined restores exactly pa1 >> PAGE_SHIFT */
    gPmapAttrTable[(ppnum_t)(pa1 >> PAGE_SHIFT)] = VM_WIMG_USE_DEFAULT;
    gPmapSetCalls.clear();
    uint32_t resetCount = 0;
    CHECK(NativeAdrenoReassertWriteCombined(spans, 2, &resetCount) == kIOReturnSuccess);
    CHECK(resetCount == 1);
    CHECK(gPmapSetCalls.size() == 1);
    CHECK(gPmapSetCalls[0].pn == (ppnum_t)(pa1 >> PAGE_SHIFT) && gPmapSetCalls[0].attr == VM_WIMG_WCOMB);

    /* Restore default and verify accounting returns to 0 */
    CHECK(NativeAdrenoSetPagesCacheMode(spans, 2, false) == kIOReturnSuccess);
    CHECK(native_adreno_cache_stats[4] == 0);

    /* Reject unaligned physical address or non-PAGE_SIZE middle span */
    if (PAGE_SIZE == 16384) {
        NativeAdrenoPhysicalSpan unaligned = {0, pa0 + 4096, 4096};
        CHECK(NativeAdrenoSetPagesCacheMode(&unaligned, 1, true) == kIOReturnBadArgument);
        CHECK(NativeAdrenoReassertWriteCombined(&unaligned, 1, &resetCount) == kIOReturnBadArgument);
        NativeAdrenoPhysicalSpan badMiddle[2] = {
            {0, pa0, 4096},
            {4096, pa1, 4096},
        };
        CHECK(NativeAdrenoSetPagesCacheMode(badMiddle, 2, true) == kIOReturnBadArgument);
    }
    std::printf("  [PASS] testPmapPfnMathNo4xOverflow (PAGE_SIZE=%u)\n", (unsigned)PAGE_SIZE);
}

int main()
{
    std::printf("=== Adreno 740 Hybrid Bridge Host Test (PAGE_SIZE=%u, PAGE_SHIFT=%u) ===\n",
                (unsigned)PAGE_SIZE, (unsigned)PAGE_SHIFT);
    testGranuleCheck();
    testPool16kGranularityAndIsolation();
    testMemorySmallAndMultiPageBos();
    testPmapPfnMathNo4xOverflow();
    std::printf("ALL 16K ADRENO BRIDGE TESTS PASSED (PAGE_SIZE=%u)\n", (unsigned)PAGE_SIZE);
    return 0;
}
