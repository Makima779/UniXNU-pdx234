// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 NM-FP-F2: Comprehensive Offline Dual-Build Unit Test Suite (-O2 & ASan+UBSan+LSan).

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "PdxFpF2Core.h"

using namespace pdxfp;
using namespace pdx_fp_f1;
using namespace pdx_fp_f15;
using namespace pdx_fp_f175;
using namespace pdx_fp_f2;

static int gPass = 0;
static int gFail = 0;

#define EXPECT_TRUE(cond) do { \
    if (cond) { ++gPass; } \
    else { ++gFail; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } \
} while (0)

#define EXPECT_EQ(a, b) do { \
    auto _a = (a); auto _b = (b); \
    if (_a == _b) { ++gPass; } \
    else { ++gFail; fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n", \
           __FILE__, __LINE__, #a, (long long)_a, #b, (long long)_b); } \
} while (0)

// ============================================================================
// Helper: Heap allocator for PdxFpRamVfs (checked by ASan+LSan for zero leaks!)
// ============================================================================
struct TestAllocCtx {
    uint64_t liveAllocs = 0;
    uint64_t liveBytes = 0;
};

static void *testAlloc(void *ctx, size_t n) {
    TestAllocCtx *c = static_cast<TestAllocCtx *>(ctx);
    void *p = malloc(n);
    if (p && c) { ++c->liveAllocs; c->liveBytes += n; }
    return p;
}

static void testFree(void *ctx, void *p, size_t n) {
    TestAllocCtx *c = static_cast<TestAllocCtx *>(ctx);
    if (p && c) { --c->liveAllocs; c->liveBytes -= n; }
    free(p);
}

static RamVfsAllocOps makeTestVfsOps(TestAllocCtx *c) {
    RamVfsAllocOps ops;
    ops.ctx = c;
    ops.alloc = &testAlloc;
    ops.free = &testFree;
    return ops;
}

// ============================================================================
// 1. RAM VFS Tests (FS 0x0a + GPFS 0x7000 Unified Store, Paths, Quotas, Leaks)
// ============================================================================
static __attribute__((noinline)) void testRamVfs() {
    TestAllocCtx actx = {};
    PdxFpRamVfs *vfs = new PdxFpRamVfs();
    vfs->init(makeTestVfsOps(&actx), 32U * 1024U); // 32 KiB quota for tight quota tests

    uint8_t *fsSb = static_cast<uint8_t *>(calloc(1, 0x5000U));
    uint8_t *gpSb = static_cast<uint8_t *>(calloc(1, 0x7E000U));

    auto fsWr32 = [&](size_t off, uint32_t v) { PdxFpRamVfs::wrLe32(fsSb + off, v); };
    auto fsRd32 = [&](size_t off) -> uint32_t { return PdxFpRamVfs::rdLe32(fsSb + off); };
    auto gpWr32 = [&](size_t off, uint32_t v) { PdxFpRamVfs::wrLe32(gpSb + off, v); };
    auto gpRd32 = [&](size_t off) -> uint32_t { return PdxFpRamVfs::rdLe32(gpSb + off); };

    // 1.1 Open non-existent file without O_CREAT -> -1, errno=ENOENT
    memset(fsSb, 0, 0x5000U);
    fsWr32(0, kFsCmdOpen);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/file_table.bin");
    fsWr32(0x104, kVfsORdOnly);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(static_cast<int32_t>(fsRd32(4)), -1);
    fsWr32(0, kFsCmdGetErrno);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(static_cast<int32_t>(fsRd32(4)), kVfsErrnoNoEnt);

    // 1.2 Create & write via FS 0x0a (exact egisap::std_write flags = 0x242)
    memset(fsSb, 0, 0x5000U);
    fsWr32(0, kFsCmdOpen);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata//file_table.bin");
    fsWr32(0x104, 0x242U); // O_RDWR | O_CREAT | O_TRUNC
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    const int32_t fd1 = static_cast<int32_t>(fsRd32(4));
    EXPECT_TRUE(fd1 >= 10);

    uint8_t payload[512] = {};
    for (size_t i = 0; i < sizeof(payload); ++i) payload[i] = static_cast<uint8_t>((i * 7U + 3U) & 0xFFU);
    memset(fsSb, 0, 0x5000U);
    fsWr32(0, kFsCmdWrite);
    fsWr32(4, static_cast<uint32_t>(fd1));
    memcpy(fsSb + 8, payload, sizeof(payload));
    fsWr32(0x4E28, sizeof(payload));
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(4), static_cast<uint32_t>(sizeof(payload)));

    // fsync + fstat + lseek + read + close
    fsWr32(0, kFsCmdFsync); fsWr32(4, static_cast<uint32_t>(fd1));
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(4), 0U);

    fsWr32(0, kFsCmdFstat); fsWr32(4, static_cast<uint32_t>(fd1));
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(0x64), 0U);
    EXPECT_EQ(fsRd32(0x30), static_cast<uint32_t>(sizeof(payload)));

    fsWr32(0, kFsCmdLseek); fsWr32(4, static_cast<uint32_t>(fd1)); fsWr32(8, 0U); fsWr32(0x0C, 0U);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(4), 0U);

    memset(fsSb, 0, 0x5000U);
    fsWr32(0, kFsCmdRead); fsWr32(4, static_cast<uint32_t>(fd1)); fsWr32(8, 20000U);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(0x4E24), static_cast<uint32_t>(sizeof(payload)));
    EXPECT_EQ(memcmp(fsSb + 4, payload, sizeof(payload)), 0);

    fsWr32(0, kFsCmdClose); fsWr32(4, static_cast<uint32_t>(fd1));
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(4), 0U);

    // 1.3 Cross-listener unity: read same file via GPFS 0x7000 cmd=0, then remove via GPFS cmd=2!
    memset(gpSb, 0, 0x7E000U);
    gpWr32(0, kGpfsCmdReadDirect);
    strcpy(reinterpret_cast<char *>(gpSb + 4), "/data/vendor_de/0/fpdata/file_table.bin");
    gpWr32(0x104, 0U);
    gpWr32(0x108, 1024U);
    EXPECT_EQ(vfs->handleGpfs(gpSb, 0x7E000U), 0);
    EXPECT_EQ(gpRd32(4), 0U);
    EXPECT_EQ(gpRd32(8), static_cast<uint32_t>(sizeof(payload)));
    EXPECT_EQ(memcmp(gpSb + 0x0C, payload, sizeof(payload)), 0);

    // GPFS write to /data/vendor/tzstorage/ (cmd=5) & rename (cmd=7) & read (cmd=4)
    memset(gpSb, 0, 0x7E000U);
    gpWr32(0, kGpfsCmdWriteData);
    strcpy(reinterpret_cast<char *>(gpSb + 4), "a.bin");
    gpWr32(0x104, 0U);
    gpWr32(0x108, 16U);
    memcpy(gpSb + 0x110, "0123456789ABCDEF", 16U);
    EXPECT_EQ(vfs->handleGpfs(gpSb, 0x7E000U), 0);
    EXPECT_EQ(gpRd32(4), 0U);
    EXPECT_EQ(gpRd32(8), 16U);

    memset(gpSb, 0, 0x7E000U);
    gpWr32(0, kGpfsCmdRenameData);
    strcpy(reinterpret_cast<char *>(gpSb + 4), "a.bin");
    strcpy(reinterpret_cast<char *>(gpSb + 0x104), "b.bin");
    EXPECT_EQ(vfs->handleGpfs(gpSb, 0x7E000U), 0);
    EXPECT_EQ(gpRd32(4), 0U);

    memset(gpSb, 0, 0x7E000U);
    gpWr32(0, kGpfsCmdReadData);
    strcpy(reinterpret_cast<char *>(gpSb + 4), "b.bin");
    gpWr32(0x104, 4U);
    gpWr32(0x108, 8U);
    EXPECT_EQ(vfs->handleGpfs(gpSb, 0x7E000U), 0);
    EXPECT_EQ(gpRd32(4), 0U);
    EXPECT_EQ(gpRd32(8), 8U);
    EXPECT_EQ(memcmp(gpSb + 0x0C, "456789AB", 8U), 0);

    // GPFS remove file written by FS 0x0a -> FS 0x0a must immediately see ENOENT!
    memset(gpSb, 0, 0x7E000U);
    gpWr32(0, kGpfsCmdRemoveDirect);
    strcpy(reinterpret_cast<char *>(gpSb + 4), "/data/vendor_de/0/fpdata/file_table.bin");
    EXPECT_EQ(vfs->handleGpfs(gpSb, 0x7E000U), 0);
    EXPECT_EQ(gpRd32(4), 0U);

    memset(fsSb, 0, 0x5000U);
    fsWr32(0, kFsCmdOpen);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/file_table.bin");
    fsWr32(0x104, kVfsORdOnly);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(static_cast<int32_t>(fsRd32(4)), -1);

    // 1.4 Path traversal / malformed path rejection tests
    const char *badPaths[] = {
        "",
        "/data/vendor_de/0/fpdata/../../etc/passwd",
        "../secret",
        "/data/bad\npath",
        "/data/bad\\path",
    };
    const uint32_t rejBefore = vfs->stats().pathRejectCnt;
    for (const char *bp : badPaths) {
        memset(fsSb, 0, 0x5000U);
        fsWr32(0, kFsCmdOpen);
        strcpy(reinterpret_cast<char *>(fsSb + 4), bp);
        fsWr32(0x104, 0x242U);
        EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
        EXPECT_EQ(static_cast<int32_t>(fsRd32(4)), -1);
    }
    // Missing NUL in 256-byte path field
    memset(fsSb, 'A', 260U);
    fsWr32(0, kFsCmdOpen);
    fsWr32(0x104, 0x242U);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(static_cast<int32_t>(fsRd32(4)), -1);
    EXPECT_EQ(vfs->stats().pathRejectCnt, rejBefore + 6U);

    // 1.5 Quota exhaustion test (quota = 32 KiB; write 40 KiB -> must fail with ENOSPC!)
    memset(gpSb, 0, 0x7E000U);
    gpWr32(0, kGpfsCmdWriteDirect);
    strcpy(reinterpret_cast<char *>(gpSb + 4), "/data/vendor_de/0/fpdata/big.bin");
    gpWr32(0x104, 0U);
    gpWr32(0x108, 40000U);
    EXPECT_EQ(vfs->handleGpfs(gpSb, 0x7E000U), 0);
    EXPECT_EQ(static_cast<int32_t>(gpRd32(4)), kVfsErrnoNoSpc);
    EXPECT_TRUE(vfs->stats().quotaRejectCnt >= 1U);

    // 1.6 Deferred unlink while open FD exists (must stay readable until close, then zero-leak free!)
    memset(fsSb, 0, 0x5000U);
    fsWr32(0, kFsCmdOpen);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/defer.bin");
    fsWr32(0x104, 0x242U);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    const int32_t fdDef = static_cast<int32_t>(fsRd32(4));
    EXPECT_TRUE(fdDef >= 10);
    fsWr32(0, kFsCmdWrite); fsWr32(4, static_cast<uint32_t>(fdDef));
    memcpy(fsSb + 8, "HELLO", 5U); fsWr32(0x4E28, 5U);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(4), 5U);

    memset(fsSb, 0, 0x5000U);
    fsWr32(0, kFsCmdUnlink);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/defer.bin");
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(4), 0U);

    fsWr32(0, kFsCmdLseek); fsWr32(4, static_cast<uint32_t>(fdDef)); fsWr32(8, 0U); fsWr32(0x0C, 0U);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    fsWr32(0, kFsCmdRead); fsWr32(4, static_cast<uint32_t>(fdDef)); fsWr32(8, 16U);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(0x4E24), 5U);
    EXPECT_EQ(memcmp(fsSb + 4, "HELLO", 5U), 0);
    fsWr32(0, kFsCmdClose); fsWr32(4, static_cast<uint32_t>(fdDef));
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);

    // 1.7 b11: Verify libdrmfs.so exact opcodes: 0x218 statfs, 0x210 mkdir -p, 0x211 testdir,
    //          0x217 rename, 0x213 remove, 0x20D recursive rmdir, 0x219/0x21A/0x21B 64-bit dir ops,
    //          GPFS cmd 12, unknown-opcode telemetry, and >512 KiB single file (up to 2 MiB)!
    memset(fsSb, 0, 0x5000U);
    fsWr32(0, kFsCmdGetPartitionFreeSize);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/file_table.bin");
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(0), kFsCmdGetPartitionFreeSize);
    EXPECT_EQ(static_cast<int32_t>(fsRd32(0x0C)), 0);
    EXPECT_TRUE(PdxFpRamVfs::rdLe64(fsSb + 4) > 0ULL && PdxFpRamVfs::rdLe64(fsSb + 4) <= 32U * 1024U);
    EXPECT_EQ(vfs->stats().statFsOps, 1U);

    // 0x218 invalid path -> ret == -1, free == 0
    memset(fsSb, 0, 0x5000U);
    fsWr32(0, kFsCmdGetPartitionFreeSize);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/../escape");
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(static_cast<int32_t>(fsRd32(0x0C)), -1);
    EXPECT_EQ(PdxFpRamVfs::rdLe64(fsSb + 4), 0ULL);

    // 0x210 mkdir -p (new nested dir + existing dir both return 0!) & 0x211 testdir
    memset(fsSb, 0, 0x5000U);
    fsWr32(0, kFsCmdMkdir);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/sub/nest");
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(4), 0U);
    // Re-running mkdir on existing dir must return 0 (matches libdrmfs.so @ 0x703c)
    fsWr32(0, kFsCmdMkdir);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/sub/nest");
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(4), 0U);
    fsWr32(0, kFsCmdTestDir);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/sub/nest");
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(4), 0U);
    fsWr32(0, kFsCmdTestDir);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/no_such_dir");
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(static_cast<int32_t>(fsRd32(4)), -1);

    // 0x217 rename + 0x219/0x21A/0x21B 64-bit dirptr opendir/readdir/closedir + 0x20D recursive rmdir
    memset(fsSb, 0, 0x5000U);
    fsWr32(0, kFsCmdOpen);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/sub/nest/t1.bin");
    fsWr32(0x104, 0x242U);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    const int32_t fdN = static_cast<int32_t>(fsRd32(4));
    EXPECT_TRUE(fdN >= 10);
    fsWr32(0, kFsCmdClose); fsWr32(4, static_cast<uint32_t>(fdN));
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);

    memset(fsSb, 0, 0x5000U);
    fsWr32(0, kFsCmdRename);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/sub/nest/t1.bin");
    strcpy(reinterpret_cast<char *>(fsSb + 0x104), "/data/vendor_de/0/fpdata/sub/nest/t2.bin");
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(4), 0U);

    memset(fsSb, 0xCC, 0x40U); // Dirty buffer to prove 64-bit dirptr + ret@+0x0C clear stale bytes!
    fsWr32(0, kFsCmdOpenDir);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/sub/nest");
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(0x0C), 0U);
    const uint64_t dh64 = PdxFpRamVfs::rdLe64(fsSb + 4);
    EXPECT_TRUE(dh64 >= 100ULL && dh64 < 104ULL);

    memset(fsSb, 0, 0x200U);
    fsWr32(0, kFsCmdReadDir);
    PdxFpRamVfs::wrLe64(fsSb + 4, dh64);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(0x117), 0U);
    EXPECT_EQ(strcmp(reinterpret_cast<const char *>(fsSb + 0x17), "t2.bin"), 0);

    memset(fsSb, 0, 0x40U);
    fsWr32(0, kFsCmdCloseDir);
    PdxFpRamVfs::wrLe64(fsSb + 4, dh64);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(4), 0U);

    // 0x213 file_remove on file & 0x20D rmdir_h recursive on dir
    memset(fsSb, 0, 0x5000U);
    fsWr32(0, kFsCmdRemove);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/sub/nest/t2.bin");
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(4), 0U);
    fsWr32(0, kFsCmdRmdir);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/sub");
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(fsRd32(4), 0U);
    fsWr32(0, kFsCmdTestDir);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/sub");
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(static_cast<int32_t>(fsRd32(4)), -1);

    // GPFS cmd 12 (version) & unknown opcode telemetry
    memset(gpSb, 0, 0x40U);
    gpWr32(0, kGpfsCmdVersion);
    EXPECT_EQ(vfs->handleGpfs(gpSb, 0x7E000U), 0);
    EXPECT_EQ(gpRd32(4), 2U);
    EXPECT_EQ(gpRd32(8), 0U);
    memset(fsSb, 0, 0x40U);
    fsWr32(0, 0x299U);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(vfs->stats().unkFsCmdCnt, 1U);
    EXPECT_EQ(vfs->stats().lastUnkFsCmd, 0x299U);
    memset(gpSb, 0, 0x40U);
    gpWr32(0, 99U);
    EXPECT_EQ(vfs->handleGpfs(gpSb, 0x7E000U), 0);
    EXPECT_EQ(vfs->stats().unkGpfsCmdCnt, 1U);
    EXPECT_EQ(vfs->stats().lastUnkGpfsCmd, 99U);

    // 1.8 Large single file (>512 KiB, covers egisap fts_write 0x179800 max) under default 4 MiB quota
    vfs->init(makeTestVfsOps(&actx)); // default 4 MiB quota, 2 MiB max single file
    memset(fsSb, 0, 0x5000U);
    fsWr32(0, kFsCmdGetPartitionFreeSize);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/big_tpl.bin");
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(PdxFpRamVfs::rdLe64(fsSb + 4), 4ULL * 1024ULL * 1024ULL);
    fsWr32(0, kFsCmdOpen);
    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/big_tpl.bin");
    fsWr32(0x104, 0x242U);
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    const int32_t fdBig = static_cast<int32_t>(fsRd32(4));
    EXPECT_TRUE(fdBig >= 10);
    for (uint32_t chunk = 0; chunk < 32U; ++chunk) { // 32 * 20000 B = 640,000 B (> 512 KiB!)
        fsWr32(0, kFsCmdWrite);
        fsWr32(4, static_cast<uint32_t>(fdBig));
        memset(fsSb + 8, static_cast<int>(chunk & 0xFFU), 20000U);
        fsWr32(0x4E28, 20000U);
        EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
        EXPECT_EQ(fsRd32(4), 20000U);
    }
    fsWr32(0, kFsCmdClose); fsWr32(4, static_cast<uint32_t>(fdBig));
    EXPECT_EQ(vfs->handleFs(fsSb, 0x5000U), 0);
    EXPECT_EQ(vfs->stats().usedBytes, 640000U);

    // 1.9 Reset must free 100% of allocated heap memory (ASan+LSan verified!)
    vfs->reset();
    EXPECT_EQ(actx.liveAllocs, 0ULL);
    EXPECT_EQ(actx.liveBytes, 0ULL);

    free(fsSb);
    free(gpSb);
    delete vfs;
}

// ============================================================================
// 2. RPMB Dual-Layer Write Guard Tests (IRON LAW: OOB/Type1/Overflow/GateOff)
// ============================================================================
struct MockRpmbHw {
    bool     gk22MagicGood = true;
    bool     hwGateArmed = false;
    uint32_t writeCallCnt = 0;
    uint32_t lastNumSectors = 0;
    uint32_t lastRelWr = 0;
    uint16_t lastFirstAddr = 0;
};

static int mockRpmbReadRo(void *ctx, const uint8_t *req512, uint32_t reqLen,
                          uint8_t *rspBuf, uint32_t rspLen, uint32_t *, uint32_t *) {
    MockRpmbHw *hw = static_cast<MockRpmbHw *>(ctx);
    if (reqLen != 512U || rspLen < 512U) return kFpErrInval;
    const uint16_t rtype = loadBe16(req512 + 510U);
    const uint16_t addr  = loadBe16(req512 + 504U);
    if (rtype != kRpmbReqReadData && rtype != kRpmbReqReadWCounter) return kFpErrPerm;
    memset(rspBuf, 0, rspLen);
    rspBuf[504] = static_cast<uint8_t>((addr >> 8) & 0xFFU);
    rspBuf[505] = static_cast<uint8_t>(addr & 0xFFU);
    const uint16_t rspType = static_cast<uint16_t>(rtype << 8); // JEDEC RPMB response: 0x0400 / 0x0200
    rspBuf[510] = static_cast<uint8_t>((rspType >> 8) & 0xFFU);
    rspBuf[511] = static_cast<uint8_t>(rspType & 0xFFU);
    if (rtype == kRpmbReqReadData && loadBe16(req512 + 506U) == 0U) {
        // Real UFS 4.0 RPMB requires Block Count != 0 in Type 4 Read Data request!
        rspBuf[508] = 0x00U; rspBuf[509] = 0x01U;
        return 0;
    }
    if (rtype == kRpmbReqReadData && addr == 124U && hw->gk22MagicGood) {
        rspBuf[228] = 'G'; rspBuf[229] = 'K'; rspBuf[230] = '2'; rspBuf[231] = '2';
    }
    return 0;
}

static int mockRpmbSetGate(void *ctx, uint32_t magic, bool enable) {
    MockRpmbHw *hw = static_cast<MockRpmbHw *>(ctx);
    if (!enable) { hw->hwGateArmed = false; return 0; }
    if (magic != kGk22PartitionMagic || !hw->gk22MagicGood) return kFpErrPerm;
    hw->hwGateArmed = true;
    return 0;
}

static int mockRpmbWriteGk(void *ctx, const uint8_t *frames, uint32_t numSectors, uint32_t relWrCount,
                           uint8_t *rsp512, uint32_t *, uint32_t *) {
    MockRpmbHw *hw = static_cast<MockRpmbHw *>(ctx);
    // Layer 2 mirror check
    if (!hw->hwGateArmed || !hw->gk22MagicGood) return kFpErrPerm;
    for (uint32_t i = 0; i < numSectors; ++i) {
        const uint8_t *f = frames + size_t(i) * 512U;
        if (loadBe16(f + 510U) != kRpmbReqWriteData) return kFpErrPerm;
        const uint32_t addr = loadBe16(f + 504U);
        if (addr < 124U || addr >= 158U) return kFpErrPerm;
    }
    ++hw->writeCallCnt;
    hw->lastNumSectors = numSectors;
    hw->lastRelWr = relWrCount;
    hw->lastFirstAddr = loadBe16(frames + 504U);
    memset(rsp512, 0, 512U);
    rsp512[504] = frames[504]; rsp512[505] = frames[505];
    rsp512[510] = 0x03U; rsp512[511] = 0x00U; // JEDEC Write Data response 0x0300 (res=0)
    return 0;
}

static void buildRpmbWrSb(uint8_t *sb, uint32_t numSectors, uint32_t relWr, uint32_t reqOff,
                          uint16_t startAddr, uint16_t reqType, uint16_t blkCntField) {
    memset(sb, 0, kLstnrRegBytesRpmb);
    storeLe32(sb + 0x00, kRpmbLstnrCmdWrite);
    storeLe32(sb + 0x04, numSectors);
    storeLe32(sb + 0x08, numSectors * 512U);
    storeLe32(sb + 0x0C, reqOff);
    storeLe32(sb + 0x14, relWr);
    for (uint32_t i = 0; i < numSectors && reqOff + (i + 1U) * 512U <= kLstnrRegBytesRpmb; ++i) {
        uint8_t *f = sb + reqOff + size_t(i) * 512U;
        const uint16_t a = static_cast<uint16_t>(startAddr + (i / (relWr ? relWr : 1U)) * (relWr ? relWr : 1U));
        f[504] = static_cast<uint8_t>((a >> 8) & 0xFFU);
        f[505] = static_cast<uint8_t>(a & 0xFFU);
        f[506] = static_cast<uint8_t>((blkCntField >> 8) & 0xFFU);
        f[507] = static_cast<uint8_t>(blkCntField & 0xFFU);
        f[510] = static_cast<uint8_t>((reqType >> 8) & 0xFFU);
        f[511] = static_cast<uint8_t>(reqType & 0xFFU);
    }
}

static __attribute__((noinline)) void testRpmbWriteGuard() {
    MockRpmbHw hw = {};
    F15HalOps ops = {};
    ops.ctx             = &hw;
    ops.rpmbReadRo      = &mockRpmbReadRo;
    ops.rpmbSetWriteGate = &mockRpmbSetGate;
    ops.rpmbWriteGk     = &mockRpmbWriteGk;

    F15Orchestrator *orch = new F15Orchestrator();
    orch->resetInPlace(ops);

    uint8_t *sb = static_cast<uint8_t *>(calloc(1, kLstnrAllocBytesRpmb));
    orch->slots[kSlotRpmb].dma.va = sb;
    orch->slots[kSlotRpmb].dma.allocBytes = kLstnrAllocBytesRpmb;

    // 2.1 Default gate=0 -> valid block 124 MUST be rejected -EPERM!
    buildRpmbWrSb(sb, 1U, 1U, 0x18U, 124U, kRpmbReqWriteData, 1U);
    EXPECT_EQ(orch->handleRpmbListenerLocal(orch->slots[kSlotRpmb]), 0);
    EXPECT_EQ(static_cast<int32_t>(loadLe32(sb + 4)), kFpErrPerm);
    EXPECT_EQ(hw.writeCallCnt, 0U);
    EXPECT_EQ(orch->rpmb.denyWriteCnt, 1U);

    // 2.2 Gate rejects uid==0 (Android main user), delete_user, delete_all
    {
        ScopedGkRpmbWriteGate g0(*orch, 0U, kKmCmdGkNewEnroll);
        EXPECT_TRUE(!g0.armed);
        EXPECT_EQ(g0.rc, kFpErrPerm);
        EXPECT_TRUE(!orch->rpmbWriteGateActive);
        EXPECT_TRUE(!hw.hwGateArmed);
    }
    {
        ScopedGkRpmbWriteGate gDel(*orch, kGkProbeUnregisteredUid, kKmCmdGkNewDeleteUser);
        EXPECT_TRUE(!gDel.armed);
        EXPECT_EQ(gDel.rc, kFpErrPerm);
    }
    {
        ScopedGkRpmbWriteGate gDelAll(*orch, kGkProbeUnregisteredUid, kKmCmdGkNewDeleteAllUsers);
        EXPECT_TRUE(!gDelAll.armed);
        EXPECT_EQ(gDelAll.rc, kFpErrPerm);
    }

    // 2.3 Gate rejects if block 124 does NOT contain 'GK22' magic!
    hw.gk22MagicGood = false;
    {
        ScopedGkRpmbWriteGate gBadMagic(*orch, kGkProbeUnregisteredUid, kKmCmdGkNewEnroll);
        EXPECT_TRUE(!gBadMagic.armed);
        EXPECT_EQ(gBadMagic.rc, kFpErrPerm);
        EXPECT_TRUE(!orch->gk22MagicVerified);
    }
    hw.gk22MagicGood = true;

    // 2.4 Inside valid uid=0x7e000001 scope: test ALL attack vectors + valid GK22 writes
    {
        ScopedGkRpmbWriteGate gOk(*orch, kGkProbeUnregisteredUid, kKmCmdGkNewEnroll);
        EXPECT_TRUE(gOk.armed);
        EXPECT_EQ(gOk.rc, 0);
        EXPECT_TRUE(orch->rpmbWriteGateActive);
        EXPECT_TRUE(orch->gk22MagicVerified);
        EXPECT_TRUE(hw.hwGateArmed);

        // Type 1 (Program Auth Key) -> ALWAYS -EPERM!
        buildRpmbWrSb(sb, 1U, 1U, 0x18U, 124U, 0x0001U, 1U);
        EXPECT_EQ(orch->handleRpmbListenerLocal(orch->slots[kSlotRpmb]), 0);
        EXPECT_EQ(static_cast<int32_t>(loadLe32(sb + 4)), kFpErrPerm);
        EXPECT_EQ(hw.writeCallCnt, 0U);

        // OOB lower: block 123 -> -EPERM!
        buildRpmbWrSb(sb, 1U, 1U, 0x18U, 123U, kRpmbReqWriteData, 1U);
        EXPECT_EQ(orch->handleRpmbListenerLocal(orch->slots[kSlotRpmb]), 0);
        EXPECT_EQ(static_cast<int32_t>(loadLe32(sb + 4)), kFpErrPerm);
        EXPECT_EQ(hw.writeCallCnt, 0U);

        // OOB upper: block 158 -> -EPERM!
        buildRpmbWrSb(sb, 1U, 1U, 0x18U, 158U, kRpmbReqWriteData, 1U);
        EXPECT_EQ(orch->handleRpmbListenerLocal(orch->slots[kSlotRpmb]), 0);
        EXPECT_EQ(static_cast<int32_t>(loadLe32(sb + 4)), kFpErrPerm);
        EXPECT_EQ(hw.writeCallCnt, 0U);

        // Crosses upper bound: block 157 + relWr=2 -> -EPERM!
        buildRpmbWrSb(sb, 2U, 2U, 0x18U, 157U, kRpmbReqWriteData, 2U);
        EXPECT_EQ(orch->handleRpmbListenerLocal(orch->slots[kSlotRpmb]), 0);
        EXPECT_EQ(static_cast<int32_t>(loadLe32(sb + 4)), kFpErrPerm);
        EXPECT_EQ(hw.writeCallCnt, 0U);

        // Integer overflow in blk_cnt: addr=0xFFFF, blk_cnt=2 -> -EPERM!
        buildRpmbWrSb(sb, 1U, 1U, 0x18U, 0xFFFFU, kRpmbReqWriteData, 2U);
        EXPECT_EQ(orch->handleRpmbListenerLocal(orch->slots[kSlotRpmb]), 0);
        EXPECT_EQ(static_cast<int32_t>(loadLe32(sb + 4)), kFpErrPerm);
        EXPECT_EQ(hw.writeCallCnt, 0U);

        // blk_cnt exceeds upper bound: addr=150, blk_cnt=10 -> -EPERM!
        buildRpmbWrSb(sb, 1U, 1U, 0x18U, 150U, kRpmbReqWriteData, 10U);
        EXPECT_EQ(orch->handleRpmbListenerLocal(orch->slots[kSlotRpmb]), 0);
        EXPECT_EQ(static_cast<int32_t>(loadLe32(sb + 4)), kFpErrPerm);
        EXPECT_EQ(hw.writeCallCnt, 0U);

        // Poisoned 2nd frame in multi-frame batch (frame 0 valid 124, frame 1 Type 1!) -> -EPERM!
        buildRpmbWrSb(sb, 2U, 2U, 0x18U, 124U, kRpmbReqWriteData, 2U);
        sb[0x18U + 512U + 511U] = 0x01U;
        EXPECT_EQ(orch->handleRpmbListenerLocal(orch->slots[kSlotRpmb]), 0);
        EXPECT_EQ(static_cast<int32_t>(loadLe32(sb + 4)), kFpErrPerm);
        EXPECT_EQ(hw.writeCallCnt, 0U);

        // Valid write: full 34 blocks 124..157 (rel_wr=17) with reqOff=0x18 (aliasing sb+0x14..+0x213!)
        buildRpmbWrSb(sb, 34U, 17U, 0x18U, 124U, kRpmbReqWriteData, 17U);
        EXPECT_EQ(orch->handleRpmbListenerLocal(orch->slots[kSlotRpmb]), 0);
        EXPECT_EQ(static_cast<int32_t>(loadLe32(sb + 4)), 0);
        EXPECT_EQ(loadLe32(sb + 8), 512U);
        EXPECT_EQ(loadLe32(sb + 0x0C), 0x14U);
        EXPECT_EQ(loadBe16(sb + 0x14U + 510U), 0x0300U);
        EXPECT_EQ(hw.writeCallCnt, 1U);
        EXPECT_EQ(orch->rpmb.writeOps, 1U);
        EXPECT_EQ(orch->rpmb.writeFrames, 34U);
        EXPECT_EQ(orch->rpmb.writeMinBlock, 124U);
        EXPECT_EQ(orch->rpmb.writeMaxBlock, 157U);
    }

    // 2.5 After RAII scope exit: gate MUST be closed -> next write returns -EPERM!
    EXPECT_TRUE(!orch->rpmbWriteGateActive);
    EXPECT_TRUE(!hw.hwGateArmed);
    buildRpmbWrSb(sb, 1U, 1U, 0x18U, 124U, kRpmbReqWriteData, 1U);
    EXPECT_EQ(orch->handleRpmbListenerLocal(orch->slots[kSlotRpmb]), 0);
    EXPECT_EQ(static_cast<int32_t>(loadLe32(sb + 4)), kFpErrPerm);
    EXPECT_EQ(hw.writeCallCnt, 1U);

    // 2.6 Back-to-back 34-sector 0x102 READs with stale 0x0400 response at +512 (exact PDX234 hardware flow!)
    {
        const uint32_t denyBefore = orch->rpmb.denyWriteCnt;
        memset(sb, 0, kLstnrAllocBytesRpmb);
        storeLe32(sb + 0x00, kRpmbLstnrCmdRead);
        storeLe32(sb + 0x04, 34U);
        storeLe32(sb + 0x08, 512U);
        storeLe32(sb + 0x0C, 0x14U);
        sb[0x14U + 505U] = 124U; sb[0x14U + 507U] = 1U; sb[0x14U + 511U] = 0x04U;
        // Pre-populate stale 0x0400 response word at sb + 0x14 + 512 (from prior read)
        sb[0x14U + 512U + 510U] = 0x04U; sb[0x14U + 512U + 511U] = 0x00U;
        EXPECT_EQ(orch->handleRpmbListenerLocal(orch->slots[kSlotRpmb]), 0);
        EXPECT_EQ(static_cast<int32_t>(loadLe32(sb + 4)), 0);
        EXPECT_EQ(loadLe32(sb + 8), 34U * 512U);
        EXPECT_EQ(loadLe32(sb + 0x0C), 0x14U);
        EXPECT_EQ(orch->rpmb.denyWriteCnt, denyBefore);

        // Second back-to-back read reusing sb directly without zeroing +512
        storeLe32(sb + 0x00, kRpmbLstnrCmdRead);
        storeLe32(sb + 0x04, 14U);
        storeLe32(sb + 0x08, 512U);
        storeLe32(sb + 0x0C, 0x14U);
        memset(sb + 0x14U, 0, 512U);
        sb[0x14U + 505U] = 144U; sb[0x14U + 507U] = 1U; sb[0x14U + 511U] = 0x04U;
        EXPECT_EQ(orch->handleRpmbListenerLocal(orch->slots[kSlotRpmb]), 0);
        EXPECT_EQ(static_cast<int32_t>(loadLe32(sb + 4)), 0);
        EXPECT_EQ(loadLe32(sb + 8), 14U * 512U);
        EXPECT_EQ(loadLe32(sb + 0x0C), 0x14U);
        EXPECT_EQ(orch->rpmb.denyWriteCnt, denyBefore);

        // Smuggled Type 3 inside 0x102 req0 MUST be denied with -EPERM and denyCode == 8!
        memset(sb, 0, kLstnrAllocBytesRpmb);
        storeLe32(sb + 0x00, kRpmbLstnrCmdRead);
        storeLe32(sb + 0x04, 1U);
        storeLe32(sb + 0x0C, 0x14U);
        sb[0x14U + 505U] = 124U; sb[0x14U + 511U] = 0x03U;
        EXPECT_EQ(orch->handleRpmbListenerLocal(orch->slots[kSlotRpmb]), 0);
        EXPECT_EQ(static_cast<int32_t>(loadLe32(sb + 4)), kFpErrPerm);
        EXPECT_EQ(orch->rpmb.denyWriteCnt, denyBefore + 1U);
        EXPECT_EQ(orch->rpmb.lastDenyCode, 8U);
    }

    orch->slots[kSlotRpmb].dma.va = nullptr;
    free(sb);
    delete orch;
}

// ============================================================================
// 3. CBOR Gatekeeper 0x21001 & 0x21002 (69 B HAT) Encode/Decode Tests
// ============================================================================
static size_t cborPutKvU(uint8_t *dst, size_t cap, uint64_t k, uint64_t v) {
    size_t n1 = cborEncodeUint(0, k, dst, cap);
    if (!n1) return 0;
    size_t n2 = cborEncodeUint(0, v, dst + n1, cap - n1);
    return n2 ? (n1 + n2) : 0;
}

static size_t cborPutKvB(uint8_t *dst, size_t cap, uint64_t k, const uint8_t *b, size_t blen) {
    size_t n1 = cborEncodeUint(0, k, dst, cap);
    if (!n1) return 0;
    size_t n2 = cborEncodeUint(2, blen, dst + n1, cap - n1);
    if (!n2 || cap - n1 - n2 < blen) return 0;
    memcpy(dst + n1 + n2, b, blen);
    return n1 + n2 + blen;
}

static __attribute__((noinline)) void testGatekeeperCbor() {
    uint8_t buf[256] = {};
    size_t len = 0;
    const uint8_t pwd[8] = { 'T','E','S','T','P','W','D','1' };

    // 3.1 Enroll req rejects uid==0 and arbitrary uid
    EXPECT_EQ(kmBuildGkNewEnrollReq(0U, pwd, 8U, buf, sizeof(buf), &len), kFpErrPerm);
    EXPECT_EQ(kmBuildGkNewEnrollReq(10U, pwd, 8U, buf, sizeof(buf), &len), kFpErrPerm);
    EXPECT_EQ(kmBuildGkNewEnrollReq(kGkProbeUnregisteredUid, pwd, 0U, buf, sizeof(buf), &len), kFpErrInval);
    EXPECT_EQ(kmBuildGkNewEnrollReq(kGkProbeUnregisteredUid, pwd, 8U, buf, sizeof(buf), &len), 0);
    EXPECT_EQ(loadLe32(buf), kKmCmdGkNewEnroll);
    EXPECT_EQ(buf[4], 0xA2U); // map(2)

    // 3.2 Enroll rsp: valid 58 B handle at offset +8
    uint8_t h58[kGkHandleBytes] = {};
    for (size_t i = 0; i < kGkHandleBytes; ++i) h58[i] = static_cast<uint8_t>(0x30U + i);
    uint8_t rsp[256] = {};
    size_t c = 8U;
    c += cborEncodeUint(5, 1ULL, rsp + c, sizeof(rsp) - c);
    c += cborPutKvB(rsp + c, sizeof(rsp) - c, 6ULL, h58, kGkHandleBytes);
    storeLe32(rsp + 0, 0U);
    storeLe32(rsp + 4, static_cast<uint32_t>(c - 8U));

    KmGkEnrollRsp er = {};
    EXPECT_TRUE(kmParseGkNewEnrollRsp(rsp, c, er));
    EXPECT_EQ(er.kmError, 0);
    EXPECT_TRUE(er.hasHandle);
    EXPECT_EQ(memcmp(er.handle, h58, kGkHandleBytes), 0);

    // Truncated & bad length & error status
    EXPECT_TRUE(!kmParseGkNewEnrollRsp(rsp, c - 1U, er));
    storeLe32(rsp + 0, static_cast<uint32_t>(-30));
    EXPECT_TRUE(kmParseGkNewEnrollRsp(rsp, 4U, er));
    EXPECT_EQ(er.kmError, -30);
    EXPECT_TRUE(!er.hasHandle);

    // 3.3 Verify rsp: 7-key CBOR map assembled into exact 69-byte hw_auth_token_t
    uint8_t hmac32[32] = {};
    for (size_t i = 0; i < 32U; ++i) hmac32[i] = static_cast<uint8_t>(0xA0U + i);
    const uint64_t chal = 0x1122334455667788ULL;
    const uint64_t uid  = 0xAABBCCDDEEFF0011ULL;
    const uint64_t aid  = 0x0102030405060708ULL;
    const uint32_t atype = 0x01000000U;
    const uint64_t ts   = 0x0000019000001234ULL;

    memset(rsp, 0, sizeof(rsp));
    c = 8U;
    c += cborEncodeUint(5, 7ULL, rsp + c, sizeof(rsp) - c);
    c += cborPutKvU(rsp + c, sizeof(rsp) - c, 11ULL, 0ULL);
    c += cborPutKvU(rsp + c, sizeof(rsp) - c, 4ULL, chal);
    c += cborPutKvU(rsp + c, sizeof(rsp) - c, 12ULL, uid);
    c += cborPutKvU(rsp + c, sizeof(rsp) - c, 13ULL, aid);
    c += cborPutKvU(rsp + c, sizeof(rsp) - c, 14ULL, atype);
    c += cborPutKvU(rsp + c, sizeof(rsp) - c, 15ULL, ts);
    c += cborPutKvB(rsp + c, sizeof(rsp) - c, 16ULL, hmac32, 32U);
    storeLe32(rsp + 0, 0U);
    storeLe32(rsp + 4, static_cast<uint32_t>(c - 8U));

    KmGkVerifyHatRsp vr = {};
    EXPECT_TRUE(kmParseGkNewVerifyRspHat(rsp, c, vr));
    EXPECT_EQ(vr.kmError, 0);
    EXPECT_TRUE(vr.hasHat);
    EXPECT_EQ(vr.hat[0], 0U);
    EXPECT_EQ(f2LoadLe64(vr.hat + 1U), chal);
    EXPECT_EQ(f2LoadLe64(vr.hat + 9U), uid);
    EXPECT_EQ(f2LoadLe64(vr.hat + 17U), aid);
    EXPECT_EQ(loadLe32(vr.hat + 25U), atype);
    EXPECT_EQ(f2LoadLe64(vr.hat + 29U), ts);
    EXPECT_EQ(memcmp(vr.hat + 37U, hmac32, 32U), 0);

    // Truncated HAT response MUST fail
    EXPECT_TRUE(!kmParseGkNewVerifyRspHat(rsp, c - 2U, vr));
    // Missing 1 key (map(6)) MUST fail
    memset(rsp, 0, sizeof(rsp));
    c = 8U;
    c += cborEncodeUint(5, 6ULL, rsp + c, sizeof(rsp) - c);
    c += cborPutKvU(rsp + c, sizeof(rsp) - c, 11ULL, 0ULL);
    c += cborPutKvU(rsp + c, sizeof(rsp) - c, 4ULL, chal);
    c += cborPutKvU(rsp + c, sizeof(rsp) - c, 12ULL, uid);
    c += cborPutKvU(rsp + c, sizeof(rsp) - c, 13ULL, aid);
    c += cborPutKvU(rsp + c, sizeof(rsp) - c, 14ULL, atype);
    c += cborPutKvB(rsp + c, sizeof(rsp) - c, 16ULL, hmac32, 32U);
    storeLe32(rsp + 0, 0U);
    storeLe32(rsp + 4, static_cast<uint32_t>(c - 8U));
    EXPECT_TRUE(!kmParseGkNewVerifyRspHat(rsp, c, vr));
}

// ============================================================================
// 4. BIX F2 Builders, Parsers & Stock Table Bit-Exact Tests
// ============================================================================
static __attribute__((noinline)) void testBixF2Codecs() {
    EXPECT_EQ(f2SelectSensorSubtype(0x06U, 0x11U), kSensorSubtypeEc617);
    EXPECT_EQ(f2SelectSensorSubtype(0x06U, 0x13U), kSensorSubtypeEc619);
    EXPECT_TRUE(f2IsVbtOk(0x00U));
    EXPECT_TRUE(f2IsVbtOk(0xD5U));
    EXPECT_TRUE(!f2IsVbtOk(0xD6U));
    EXPECT_TRUE(!f2IsVbtOk(0xFFU));

    uint8_t t08[kQualTableBytes] = {}, t0B[kQualTableBytes] = {};
    f2FillQualTable08(kSensorSubtypeEc617, t08);
    f2FillQualTable0B(kSensorSubtypeEc617, t0B);
    unsigned nz08 = 0, nz0B = 0;
    for (size_t i = 0; i < kQualTableBytes; ++i) {
        if (t08[i]) ++nz08;
        if (t0B[i]) ++nz0B;
    }
    EXPECT_EQ(nz08, 54U);
    EXPECT_EQ(nz0B, 25U);
    EXPECT_EQ(t08[56], 72U);
    EXPECT_EQ(t0B[65], 40U);

    f2FillQualTable08(kSensorSubtypeEc619, t08);
    f2FillQualTable0B(kSensorSubtypeEc619, t0B);
    EXPECT_EQ(t08[56], 50U);
    EXPECT_EQ(t0B[65], 20U);

    // 0x0010 enroll_start payload
    uint8_t hat69[kGkHatBytes] = {};
    memset(hat69, 0x5AU, sizeof(hat69));
    uint8_t *pkt = static_cast<uint8_t *>(calloc(1, 2048U));
    size_t plen = 0;
    EXPECT_EQ(f2BuildEnrollStart10Payload(hat69, kSensorSubtypeEc617, 0U, kFpRamVfsUri, t08, t0B, pkt, 2048U, &plen), 0);
    EXPECT_EQ(loadLe32(pkt + 0), 19U);
    EXPECT_TRUE(plen > 1500U && plen < 1800U);

    // 0x0020 verify_start payload must include {3,1} and MUST NOT include 0x6104010D bypass!
    EXPECT_EQ(f2BuildVerifyStart20Payload(kSensorSubtypeEc617, 0U, kFpRamVfsUri, t08, t0B, pkt, 2048U, &plen), 0);
    EXPECT_EQ(loadLe32(pkt + 0), 24U);
    EXPECT_TRUE(plen > 1450U && plen < 1800U);
    size_t off = 8U;
    bool foundStore31 = false, foundFodBypass = false;
    while (off + 8U <= plen) {
        const uint32_t tag = loadLe32(pkt + off);
        const uint32_t tl  = loadLe32(pkt + off + 4U);
        if (tag == kBixTlvTagDataStoreFlags && tl == 8U &&
            loadLe32(pkt + off + 8U) == 3U && loadLe32(pkt + off + 12U) == 1U) {
            foundStore31 = true;
        }
        if (tag == kBixTlvTagFodFlow) foundFodBypass = true;
        off += 8U + tl;
    }
    EXPECT_TRUE(foundStore31);
    EXPECT_TRUE(!foundFodBypass);

    // b13: Default username MUST match stock libree_bix_agent.so ("User-0") with ZERO underscores,
    // because egisap extract_tag() splits on FIRST '_' (strchr) and bix_account_from_string() rejects '_'!
    EXPECT_EQ(strcmp(kFpDefaultUser, "User-0"), 0);
    auto egisapExtractTagAccepts = [](const char *fname) -> bool {
        const char *u = strchr(fname, '_');
        if (!u || u == fname) return false;
        // Account prefix before '_' must match bix_account_from_string: [A-Za-z0-9\- ]
        for (const char *c = fname; c < u; ++c) {
            const bool ok = (*c >= 'A' && *c <= 'Z') || (*c >= 'a' && *c <= 'z') ||
                            (*c >= '0' && *c <= '9') || *c == '-' || *c == ' ';
            if (!ok) return false;
        }
        // Subtype between first '_' and last '.' must be decimal digits only
        const char *dot = strrchr(u + 1, '.');
        if (!dot || dot == u + 1) return false;
        for (const char *c = u + 1; c < dot; ++c) {
            if (*c < '0' || *c > '9') return false;
        }
        return true;
    };
    EXPECT_TRUE(egisapExtractTagAccepts("User-0-SUID-251D3D36304E484342_0.template_FID-1134577131"));
    EXPECT_TRUE(!egisapExtractTagAccepts("USER_0-SUID-251D3D36304E484342_0.template_FID-1134577131"));

    // b13: Non-capture 0x0020 payload for 0x3003 (exact bix_agent::ree_cmd_non_capture_start 6 TLVs)
    EXPECT_EQ(f2BuildNonCaptureStart20Payload(kFpRamVfsUri, pkt, 2048U, &plen), 0);
    EXPECT_EQ(loadLe32(pkt + 0), 6U);
    {
        size_t ncOff = 8U;
        bool hasNcTag = false, hasSensor10 = false, hasStore31 = false, hasPath = false, hasId1 = false, hasExt1 = false;
        while (ncOff + 8U <= plen) {
            const uint32_t tag = loadLe32(pkt + ncOff);
            const uint32_t tl  = loadLe32(pkt + ncOff + 4U);
            const uint8_t *v   = pkt + ncOff + 8U;
            if (tag == kBixTlvTagNonCapture && tl == 8U && loadLe32(v) == 0U && loadLe32(v + 4U) == 0U) hasNcTag = true;
            if (tag == kBixTlvTagSensorInitFlags && tl == 8U && loadLe32(v) == 1U && loadLe32(v + 4U) == 0U) hasSensor10 = true;
            if (tag == kBixTlvTagDataStoreFlags && tl == 8U && loadLe32(v) == 3U && loadLe32(v + 4U) == 1U) hasStore31 = true;
            if (tag == kBixTlvTagStorePath && tl == strlen(kFpRamVfsUri) + 1U && strcmp(reinterpret_cast<const char *>(v), kFpRamVfsUri) == 0) hasPath = true;
            if (tag == kBixTlvTagRepoIdType && tl == 4U && loadLe32(v) == 1U) hasId1 = true;
            if (tag == kBixTlvTagFileExtFlags && tl == 4U && loadLe32(v) == 1U) hasExt1 = true;
            ncOff += 8U + tl;
        }
        EXPECT_TRUE(hasNcTag && hasSensor10 && hasStore31 && hasPath && hasId1 && hasExt1);
    }

    // 0x0011(6) commit & 0x3003 remove payloads
    EXPECT_EQ(f2BuildEnrollCommit11Payload(kFpIdentityType, kFpDefaultUser, 0U, pkt, 2048U, &plen), 0);
    EXPECT_EQ(loadLe32(pkt + 0), kBixSubcmdCommit);
    EXPECT_EQ(loadLe32(pkt + 4), 2U);
    EXPECT_EQ(loadLe32(pkt + 12), kBixTlvTagAccountInfo);
    EXPECT_EQ(loadLe32(pkt + 16), static_cast<uint32_t>(kAccountInfoBytes));
    EXPECT_EQ(loadLe32(pkt + 20), 20U); // strlen("User-0")=6 + 14 = 20

    EXPECT_EQ(f2BuildRemoveTemplate3003Payload(kFpIdentityType, 2U, "User-0-SUID-1234", pkt, 2048U, &plen), 0);
    EXPECT_EQ(loadLe32(pkt + 0), 1U);
    EXPECT_EQ(pkt[16U + 8U], 2U); // slot_index == 2
    free(pkt);

    // Parse RET 0x00544552 & RVT 0x00545652 + ATAT 0x54415441
    uint8_t rsp[512] = {};
    storeLe32(rsp + 16U, kBixTlvTagEnrollRet);
    storeLe32(rsp + 20U, 0x40U);
    storeLe32(rsp + 24U + 0x00U, 0U);
    storeLe32(rsp + 24U + 0x04U, kBixImgNormal);
    storeLe32(rsp + 24U + 0x2CU, kBixFtcDone);
    storeLe32(rsp + 24U + 0x34U, kBixFtxDone);
    F2EnrollStepResult er = {};
    EXPECT_EQ(f2ParseEnrollRet11Response(rsp, 24U + 0x40U, &er), 0);
    EXPECT_EQ(er.errCode, 0);
    EXPECT_EQ(er.imgStatus, kBixImgNormal);
    EXPECT_EQ(er.ftx, kBixFtxDone);

    memset(rsp, 0, sizeof(rsp));
    storeLe32(rsp + 16U, kBixTlvTagVerifyRvt);
    storeLe32(rsp + 20U, 0x15CU);
    storeLe32(rsp + 24U + 0x04U, kBixImgNormal);
    storeLe32(rsp + 24U + 0x2CU, kBixFtcDone);
    storeLe32(rsp + 24U + 0x38U, kBixFtmMatched);
    rsp[24U + 0x48U] = 3U; // slot 3
    const size_t hatOff = 24U + 0x15CU;
    storeLe32(rsp + hatOff, kBixTlvTagVerifyHat);
    storeLe32(rsp + hatOff + 4U, kGkHatBytes);
    memset(rsp + hatOff + 8U, 0x77U, kGkHatBytes);
    F2VerifyStepResult vr = {};
    EXPECT_EQ(f2ParseVerifyRvt21Response(rsp, hatOff + 8U + kGkHatBytes, &vr), 0);
    EXPECT_TRUE(vr.matched);
    EXPECT_EQ(vr.matchedSlot, 3U);
    EXPECT_TRUE(vr.hasHat);
    EXPECT_TRUE(vr.hatNonZero);
    EXPECT_EQ(vr.hatLen, static_cast<uint32_t>(kGkHatBytes));

    // b13: Stale non-zero ATAT returned by egisap when ftm == 1 (NO_MATCH) MUST be suppressed!
    storeLe32(rsp + 24U + 0x38U, kBixFtmNotMatch);
    F2VerifyStepResult vrNoMatch = {};
    EXPECT_EQ(f2ParseVerifyRvt21Response(rsp, hatOff + 8U + kGkHatBytes, &vrNoMatch), 0);
    EXPECT_TRUE(!vrNoMatch.matched);
    EXPECT_EQ(vrNoMatch.ftm, kBixFtmNotMatch);
    EXPECT_TRUE(!vrNoMatch.hasHat);
    EXPECT_TRUE(!vrNoMatch.hatNonZero);
    EXPECT_EQ(vrNoMatch.hatLen, 0U);

    // Parse 0x01022005 registration table
    uint8_t regBuf[kRegTableBytes] = {};
    storeLe32(regBuf + 0U, 1001U);
    storeLe32(regBuf + 12U, 1004U);
    storeLe32(regBuf + 0x32U, 1U); // validFlag = 1
    strcpy(reinterpret_cast<char *>(regBuf + 0x36U), "USER_0-SUID-AABB");
    F2RegTable rt = {};
    EXPECT_EQ(f2ParseRegTable01022005(regBuf, sizeof(regBuf), &rt), 0);
    EXPECT_EQ(rt.count, 2U);
    EXPECT_EQ(rt.fids[0], 1001U);
    EXPECT_EQ(rt.fids[3], 1004U);
    EXPECT_EQ(strcmp(rt.identity, "USER_0-SUID-AABB"), 0);

    // Command parser
    EXPECT_EQ(static_cast<int>(f2ParseCmd("f2 init").sub), static_cast<int>(F2SubCmd::Init));
    EXPECT_EQ(static_cast<int>(f2ParseCmd(" f2 gk_enroll").sub), static_cast<int>(F2SubCmd::GkEnroll));
    EXPECT_EQ(static_cast<int>(f2ParseCmd("f2 gk_verify").sub), static_cast<int>(F2SubCmd::GkVerify));
    EXPECT_EQ(static_cast<int>(f2ParseCmd("f2 enroll_step").sub), static_cast<int>(F2SubCmd::EnrollStepAuto));
    EXPECT_EQ(static_cast<int>(f2ParseCmd("f2 enroll_step arm").sub), static_cast<int>(F2SubCmd::EnrollStepArm));
    EXPECT_EQ(static_cast<int>(f2ParseCmd("f2 enroll_step commit").sub), static_cast<int>(F2SubCmd::EnrollStepCommit));
    EXPECT_EQ(static_cast<int>(f2ParseCmd("f2 verify_step arm").sub), static_cast<int>(F2SubCmd::VerifyStepArm));
    EXPECT_EQ(static_cast<int>(f2ParseCmd("f2 verify_step match").sub), static_cast<int>(F2SubCmd::VerifyStepMatch));
    auto d1 = f2ParseCmd("f2 del 42");
    EXPECT_EQ(static_cast<int>(d1.sub), static_cast<int>(F2SubCmd::DelOne));
    EXPECT_EQ(d1.argU32, 42U);
    EXPECT_EQ(static_cast<int>(f2ParseCmd("f2 del all").sub), static_cast<int>(F2SubCmd::DelAll));
    EXPECT_EQ(static_cast<int>(f2ParseCmd("f2 disarm clear").sub), static_cast<int>(F2SubCmd::DisarmClear));
    EXPECT_EQ(static_cast<int>(f2ParseCmd("f175").sub), static_cast<int>(F2SubCmd::NotF2));

    // b10: Set-property builders (0xFFFFFFFE) & exact bix_agent 0x20017 finger-off mask
    uint8_t propBuf[16] = {};
    size_t propLen = 0;
    EXPECT_EQ(f2BuildSetPropU32Payload(kBixPropEnrollTriggerType, 1U, propBuf, sizeof(propBuf), &propLen), 0);
    EXPECT_EQ(propLen, 8U);
    EXPECT_EQ(loadLe32(propBuf + 0U), kBixPropEnrollTriggerType);
    EXPECT_EQ(loadLe32(propBuf + 4U), 1U);
    EXPECT_EQ(f2BuildSetPropU32Payload(kBixPropVerifyTriggerType, 1U, propBuf, 4U, &propLen), kFpErrInval);

    EXPECT_EQ(f2BuildSetPropU64Payload(kBixPropVerifyOpId, 0x1122334455667788ULL, propBuf, sizeof(propBuf), &propLen), 0);
    EXPECT_EQ(propLen, 12U);
    EXPECT_EQ(loadLe32(propBuf + 0U), kBixPropVerifyOpId);
    EXPECT_EQ(f2LoadLe64(propBuf + 4U), 0x1122334455667788ULL);
    EXPECT_EQ(f2BuildSetPropU64Payload(kBixPropVerifyOpId, 1ULL, propBuf, 8U, &propLen), kFpErrInval);

    for (uint32_t img = 0; img < 32U; ++img) {
        const bool expectedOff = (img == 0U || img == 1U || img == 2U || img == 4U || img == 17U);
        EXPECT_EQ(f2IsFingerOffImg(img), expectedOff);
    }
}

// ============================================================================
// 5. Full End-to-End Mock F2Session Closed Loop + VBT Fault + Zero-Leak Audit
// ============================================================================
struct FullF2MockEnv {
    // Hardware state
    uint32_t bob1Mv = 3400U;
    bool     gpio9High = false;
    bool     gpio42High = false;
    bool     gpio40PullUp = false;
    bool     gpio40IrqArmed = false;
    bool     gpio40IrqLevelHigh = false;
    uint32_t gpio40Level = 0U;
    uint32_t ahbCbcr = 0x00000001U;
    uint64_t nextPa = 0x90000000ULL;
    uint32_t liveDma = 0;

    // RPMB HW state
    MockRpmbHw rpmbHw = {};
    uint32_t   rpmbWc = 12990U;

    // TZ / Egis / KM state
    bool     hmacInitialized = false;
    bool     enrolledInGk = false;
    uint8_t  gkHandle[kGkHandleBytes] = {};
    uint64_t preEnrollChal = 0xCAFEBABE12345678ULL;
    uint8_t  injectVbt = 0x42U;
    bool     spiPowerOn = false;
    uint32_t spiOffCount = 0;
    uint32_t cmdsWhileSpiOff = 0;
    bool     enrollOpen = false;
    bool     verifyOpen = false;
    bool     verifyIsNonCapture = false;
    uint32_t nonCaptureOpenCnt = 0;
    uint32_t enrollTriggerType = 0;
    uint32_t verifyTriggerType = 0;
    uint64_t verifyOpId = 0;
    bool     sensorDetectArmed = false;
    bool     sensorHasTouchIrq = false; // Simulated ET603 local_8c==1 (THH)
    bool     injectThlOnce = false;     // Simulated ET603 local_8c==2 (THL recalibration -> ftc=2, img=0)
    bool     injectDupOnce = false;     // Simulated BIX_FTX_DUPLICATE (ftx=2 -> requires 0x0011(0xFE))
    bool     injectCommitErrOnce = false; // Simulated non-zero RET+0x00 errCode on 0x0011(6) commit
    bool     verifyAwaitingFinal = false; // Mirrors egisap st_finalizing(4) after MATCH until 0x0021(0xFE)
    uint32_t enrollDupAckCnt = 0;
    uint32_t verifySkipLearnCnt = 0;
    uint32_t enrollSteps = 0;
    bool     templateStored = false;
    uint32_t storedFid = 0;
    bool     nextVerifyMatches = true;
    uint8_t *slotVa[16] = {};
    uint64_t slotPa[16] = {};
    size_t   slotSz[16] = {};
    uint32_t slotCnt = 0;
    F2Session *sess = nullptr;
};

static uint8_t *mockFindVa(FullF2MockEnv *e, uint64_t pa) {
    for (uint32_t i = 0; i < e->slotCnt; ++i) {
        if (e->slotVa[i] && pa >= e->slotPa[i] && pa < e->slotPa[i] + e->slotSz[i]) {
            return e->slotVa[i] + (pa - e->slotPa[i]);
        }
    }
    return nullptr;
}

static int mockAllocContig(void *ctx, size_t bytes, F15DmaBuf *out) {
    FullF2MockEnv *e = static_cast<FullF2MockEnv *>(ctx);
    uint8_t *p = static_cast<uint8_t *>(calloc(1, bytes));
    if (!p) return kFpErrNoMem;
    out->handle = p;
    out->va = p;
    out->pa = e->nextPa;
    out->allocBytes = bytes;
    out->prepared = true;
    e->nextPa += ((bytes + 0xFFFFULL) & ~0xFFFFULL);
    if (e->slotCnt < 16U) {
        e->slotVa[e->slotCnt] = p;
        e->slotPa[e->slotCnt] = out->pa;
        e->slotSz[e->slotCnt] = bytes;
        ++e->slotCnt;
    }
    ++e->liveDma;
    return 0;
}

static void mockFreeContig(void *ctx, F15DmaBuf *buf) {
    FullF2MockEnv *e = static_cast<FullF2MockEnv *>(ctx);
    if (!buf || !buf->va) return;
    for (uint32_t i = 0; i < e->slotCnt; ++i) {
        if (e->slotVa[i] == buf->va) e->slotVa[i] = nullptr;
    }
    free(buf->va);
    buf->va = nullptr;
    buf->handle = nullptr;
    buf->prepared = false;
    --e->liveDma;
}

static F15SmcResult mockSmcCall(void *ctx, uint64_t fid, uint64_t, uint64_t a0, uint64_t, uint64_t a2, uint64_t) {
    FullF2MockEnv *e = static_cast<FullF2MockEnv *>(ctx);
    F15SmcResult r = {};
    if (fid == kSmcFidEnableShmBridge || fid == kSmcFidDeleteShmBridge) { r.x0 = 0; return r; }
    if (fid == kSmcFidCreateShmBridge) { r.x0 = 0; r.x1 = 0; r.x2 = 0x5500ULL + e->slotCnt; return r; }
    if (fid != kSmcFidInvokeSmc) { r.x0 = -1; return r; }

    uint8_t *inVa = mockFindVa(e, a0);
    uint8_t *outVa = mockFindVa(e, a2);
    if (!inVa || !outVa) { r.x0 = -1; return r; }
    memset(outVa, 0, 64U);

    const uint32_t tzhandle = loadLe32(inVa + 0U);
    const uint32_t op       = loadLe32(inVa + 4U);
    const uint32_t counts   = loadLe32(inVa + 8U);
    const uint32_t bi = smciBi(counts), bo = smciBo(counts);
    auto argOff = [&](uint32_t idx) -> uint32_t { return loadLe32(inVa + 12U + 8U * idx); };
    auto argSz  = [&](uint32_t idx) -> uint32_t { return loadLe32(inVa + 12U + 8U * idx + 4U); };
    auto setOutSz = [&](uint32_t boIdx, uint32_t sz) { storeLe32(inVa + 12U + 8U * (bi + boIdx) + 4U, sz); };
    auto setObjOut = [&](uint32_t ooIdx, uint32_t h) { storeLe32(inVa + 12U + 8U * (bi + bo + smciOi(counts) + ooIdx), h); };

    r.x0 = 0; r.x1 = kSmciRespSuccess; r.x2 = 0;

    if (op == kObjOpRelease) return r;
    if (tzhandle == kRootEnvHandle && op == kRootEnvOpRegisterAsClient) { setObjOut(0, 0x0002U); return r; }
    if (tzhandle == 0x0002U && op == kClientEnvOpOpen) {
        const uint32_t uid = loadLe32(inVa + argOff(0));
        if (uid == kUidAppLoader) setObjOut(0, 0x101U);
        else if (uid == kUidQseeComCompatAppLoader) setObjOut(0, 0x102U);
        else if (uid == kUidRegisterListenerCbo) setObjOut(0, 0x110U + e->slotCnt);
        else r.x2 = 1;
        return r;
    }
    if (tzhandle == 0x101U && op == kAppLoader3OpLoadFromBuffer) { setObjOut(0, 0x201U); return r; }
    if (tzhandle == 0x201U && op == kAppCtrlOpGetAppObject) { setObjOut(0, 0x301U); return r; }
    if (tzhandle == 0x102U && op == kAppLoaderOpLookupApp) { setObjOut(0, 0x401U); return r; }
    if ((tzhandle & 0xF00U) == 0x100U && op == kRegLstnrOpRegister) { return r; }

    // Keymaster64 (0x401): 0x205, 0x21001, 0x21002
    if (tzhandle == 0x401U && op == kQseeComOpSendRequest) {
        const uint8_t *req = inVa + argOff(0);
        uint8_t *rsp = inVa + argOff(bi + 1U);
        const uint32_t cmd = loadLe32(req);
        if (cmd == kKmCmdGetAuthTokenKey) {
            storeLe32(rsp + 0, 0U);
            storeLe32(rsp + 4, 12U);
            storeLe32(rsp + 8, kKm205EnvelopeBytes);
            memset(rsp + 12, 0x42U, kKm205EnvelopeBytes);
            setOutSz(1U, 12U + kKm205EnvelopeBytes);
            return r;
        }
        if (cmd == kKmCmdGkNewEnroll) {
            // Simulate QTEE writing 1 block (124) through Listener 0x2000 -> validates dual-layer gate!
            uint8_t *rpmbSb = e->sess->orch.slots[kSlotRpmb].dma.va;
            buildRpmbWrSb(rpmbSb, 1U, 1U, 0x18U, 124U, kRpmbReqWriteData, 1U);
            (void)e->sess->orch.handleRpmbListenerLocal(e->sess->orch.slots[kSlotRpmb]);
            if (static_cast<int32_t>(loadLe32(rpmbSb + 4)) != 0) {
                storeLe32(rsp, static_cast<uint32_t>(-1));
                setOutSz(1U, 4U);
                return r;
            }
            ++e->rpmbWc;
            e->enrolledInGk = true;
            for (size_t i = 0; i < kGkHandleBytes; ++i) e->gkHandle[i] = static_cast<uint8_t>(0x60U + i);
            size_t c = 8U;
            c += cborEncodeUint(5, 1ULL, rsp + c, 256U - c);
            c += cborPutKvB(rsp + c, 256U - c, 6ULL, e->gkHandle, kGkHandleBytes);
            storeLe32(rsp + 0, 0U);
            storeLe32(rsp + 4, static_cast<uint32_t>(c - 8U));
            setOutSz(1U, static_cast<uint32_t>(c));
            return r;
        }
        if (cmd == kKmCmdGkNewVerify) {
            uint8_t hmac32[32] = {};
            memset(hmac32, 0x99U, sizeof(hmac32));
            size_t c = 8U;
            c += cborEncodeUint(5, 7ULL, rsp + c, 256U - c);
            c += cborPutKvU(rsp + c, 256U - c, 11ULL, 0ULL);
            c += cborPutKvU(rsp + c, 256U - c, 4ULL, e->preEnrollChal);
            c += cborPutKvU(rsp + c, 256U - c, 12ULL, 0x1234ULL);
            c += cborPutKvU(rsp + c, 256U - c, 13ULL, 0x5678ULL);
            c += cborPutKvU(rsp + c, 256U - c, 14ULL, 0x01000000ULL);
            c += cborPutKvU(rsp + c, 256U - c, 15ULL, 0x0000000100000000ULL);
            c += cborPutKvB(rsp + c, 256U - c, 16ULL, hmac32, 32U);
            storeLe32(rsp + 0, 0U);
            storeLe32(rsp + 4, static_cast<uint32_t>(c - 8U));
            setOutSz(1U, static_cast<uint32_t>(c));
            return r;
        }
    }

    // EgisComm (0x301): op=0 chunked BIX command (counts=0x0021: BI[0]=prefix+tci, BO[0]=chunkWin, BO[1]=4B taRet)
    if (tzhandle == 0x301U && op == 0U) {
        const uint32_t bi0Cap = argSz(0U);
        const uint32_t bo0Cap = argSz(bi + 0U);
        const uint32_t bo1Cap = argSz(bi + 1U);
        // Enforce SM8550 QTEE Mink Object_ERROR_MAXDATA (-95) threshold (~3712 B for 4096 B acceptBufSize)!
        if (bi0Cap + bo0Cap + bo1Cap > 3712U) {
            r.x2 = static_cast<uint64_t>(static_cast<int64_t>(-95));
            return r;
        }
        const uint8_t *bi0 = inVa + argOff(0);
        const uint32_t bixCmd = loadLe32(bi0 + 0x14U);
        const uint8_t *inPay = bi0 + 0x24U; // 0x10 prefix + 0x14 TCI header
        uint8_t *bo0 = inVa + argOff(bi + 0U);
        uint8_t *bo1 = inVa + argOff(bi + 1U);
        if (bo0Cap > 0U) memset(bo0, 0, bo0Cap);
        memset(bo1, 0, bo1Cap);
        uint8_t *outPay = (bo0Cap >= kEgisChunkHdrBytes) ? (bo0 + kEgisChunkHdrBytes) : nullptr;
        uint32_t outLen = 0;

        if (bixCmd == kBixCmdInitHmacKey) {
            e->hmacInitialized = true;
            storeLe32(outPay, 0U); outLen = 4U;
        } else if (bixCmd == kBixCmdNotifySpiPower) {
            // Payload: multi-TLV [count=1, body=12, tag=0x20070103, len=4, val=0|1]
            const uint32_t en = loadLe32(inPay + 16U);
            e->spiPowerOn = (en != 0U);
            if (!e->spiPowerOn) ++e->spiOffCount;
            outLen = 0U;
        } else if (bixCmd == kBixCmdInitSensor) {
            outLen = 0U;
        } else if (bixCmd == kBixCmdSetProperty) {
            if (!e->spiPowerOn) ++e->cmdsWhileSpiOff;
            const uint32_t prop = loadLe32(inPay + 0U);
            if (prop == kBixPropEnrollTriggerType) e->enrollTriggerType = loadLe32(inPay + 4U);
            else if (prop == kBixPropVerifyTriggerType) e->verifyTriggerType = loadLe32(inPay + 4U);
            else if (prop == kBixPropVerifyOpId) e->verifyOpId = f2LoadLe64(inPay + 4U);
            outLen = 0U;
        } else if (bixCmd == kBixCmdSetActiveGroup) {
            if (!e->verifyOpen) {
                storeLe32(bo0 + 0x00U, 0U);
                storeLe64Unaligned(bo0 + 0x04U, 0ULL);
                storeLe32(bo1 + 0x00U, 1U); // Real egisap requires 0x0020 open before 0x8003!
                setOutSz(0U, static_cast<uint32_t>(kEgisChunkHdrBytes));
                setOutSz(1U, 4U);
                return r;
            }
            outLen = 0U;
        } else if (bixCmd == kBixCmdPreEnroll) {
            storeLe64Unaligned(outPay, e->preEnrollChal); outLen = 8U;
        } else if (bixCmd == kBixCmdGetProperty) {
            if (!e->spiPowerOn) ++e->cmdsWhileSpiOff;
            const uint32_t prop = loadLe32(inPay);
            if (prop == kBixPropSensorInfo128) { outPay[6] = 0x06U; outPay[7] = 0x11U; outLen = 128U; }
            else if (prop == kBixPropAuthId) { storeLe64Unaligned(outPay, 0x778899AABBCCDDEEULL); outLen = 8U; }
            else if (prop == kBixPropSensorVbt) { outPay[0] = e->injectVbt; outLen = 1U; }
            else if (prop == kBixPropNextFid) { storeLe32(outPay, 42U); outLen = 4U; }
            else if (prop == kBixPropEnrollPct) { outPay[0] = static_cast<uint8_t>(e->enrollSteps >= 2U ? 100U : (e->enrollSteps * 50U)); outLen = 1U; }
            else if (prop == kBixPropRegTable) {
                if (e->templateStored) {
                    storeLe32(outPay + 0U, e->storedFid);
                    storeLe32(outPay + 0x32U, 1U);
                    strcpy(reinterpret_cast<char *>(outPay + 0x36U), "User-0-SUID-MOCK");
                }
                outLen = kRegTableBytes;
            }
        } else if (bixCmd == kBixCmdEnrollStart) {
            // Enforce stock egisap L22101: TLV 0xA1040102 (kBixTlvTagRepoIdType) MUST equal 1!
            const uint32_t bodyBytes = loadLe32(inPay + 4U);
            uint32_t repoIdType = 0U;
            size_t off = 8U;
            while (off + 8U <= 8U + bodyBytes) {
                const uint32_t t = loadLe32(inPay + off);
                const uint32_t l = loadLe32(inPay + off + 4U);
                if (t == kBixTlvTagRepoIdType && l >= 4U) repoIdType = loadLe32(inPay + off + 8U);
                off += 8U + l;
            }
            if (repoIdType != kFpIdentityType) {
                storeLe32(bo0 + 0x00U, 0U); storeLe64Unaligned(bo0 + 0x04U, 0ULL);
                storeLe32(bo1 + 0x00U, 3U); setOutSz(0U, static_cast<uint32_t>(kEgisChunkHdrBytes)); setOutSz(1U, 4U);
                return r;
            }
            e->enrollOpen = true; e->enrollSteps = 0; e->sensorDetectArmed = false; e->sensorHasTouchIrq = false;
        } else if (bixCmd == kBixCmdEnrollExec) {
            if (!e->spiPowerOn) ++e->cmdsWhileSpiOff;
            const uint32_t sub = loadLe32(inPay);
            if (sub == kBixSubcmdCapture) {
                storeLe32(outPay + 16U, kBixTlvTagEnrollRet);
                storeLe32(outPay + 20U, 0x40U);
                if (e->injectThlOnce) {
                    e->injectThlOnce = false;
                    e->sensorDetectArmed = true;
                    e->sensorHasTouchIrq = false;
                    storeLe32(outPay + 24U + 0x04U, kBixImgNone);
                    storeLe32(outPay + 24U + 0x2CU, kBixFtcDetectArmed);
                } else if (e->enrollTriggerType == 1U && !e->sensorHasTouchIrq) {
                    // Real ET603 WOT behavior: no interrupt yet -> set_detect_mode -> ftc=2, img=0!
                    e->sensorDetectArmed = true;
                    storeLe32(outPay + 24U + 0x04U, kBixImgNone);
                    storeLe32(outPay + 24U + 0x2CU, kBixFtcDetectArmed);
                } else {
                    e->sensorDetectArmed = false;
                    e->sensorHasTouchIrq = false;
                    storeLe32(outPay + 24U + 0x04U, kBixImgNormal);
                    storeLe32(outPay + 24U + 0x2CU, kBixFtcDone);
                }
                outLen = 24U + 0x40U;
            } else if (sub == kBixSubcmdProcess) {
                storeLe32(outPay + 16U, kBixTlvTagEnrollRet);
                storeLe32(outPay + 20U, 0x40U);
                storeLe32(outPay + 24U + 0x04U, kBixImgNormal);
                storeLe32(outPay + 24U + 0x2CU, kBixFtcDone);
                if (e->injectDupOnce) {
                    e->injectDupOnce = false;
                    storeLe32(outPay + 24U + 0x34U, kBixFtxDuplicate);
                } else {
                    ++e->enrollSteps;
                    storeLe32(outPay + 24U + 0x34U, (e->enrollSteps >= 2U) ? kBixFtxDone : kBixFtxNotComp);
                }
                outLen = 24U + 0x40U;
            } else if (sub == kBixSubcmdFingerOff) {
                storeLe32(outPay + 16U, kBixTlvTagEnrollRet);
                storeLe32(outPay + 20U, 0x40U);
                storeLe32(outPay + 24U + 0x04U, (e->gpio40Level != 0U) ? kBixImgNormal : kBixImgEmpty);
                storeLe32(outPay + 24U + 0x2CU, kBixFtcDetectArmed);
                outLen = 24U + 0x40U;
            } else if (sub == kBixSubcmdSkipLearn) {
                ++e->enrollDupAckCnt;
                outLen = 0U;
            } else if (sub == kBixSubcmdCommit) {
                // Enforce stock egisap repo+0x218 check: accountInfo +0x04 MUST equal kFpIdentityType (1)!
                // Multi-TLV layout after subcmd(4): count(4), body(4), tag(4)=0x40040105, len(4)=0x10d, acct[0..]
                const uint32_t acctTag = loadLe32(inPay + 12U);
                const uint32_t acctIdType = loadLe32(inPay + 20U + 4U);
                const char *acctUser = reinterpret_cast<const char *>(inPay + 20U + 0x0DU);
                const bool badUnderscore = (strchr(acctUser, '_') != nullptr);
                if (acctTag != kBixTlvTagAccountInfo || acctIdType != kFpIdentityType || badUnderscore || e->injectCommitErrOnce) {
                    e->injectCommitErrOnce = false;
                    storeLe32(outPay + 16U, kBixTlvTagEnrollRet);
                    storeLe32(outPay + 20U, 0x40U);
                    storeLe32(outPay + 24U + 0x00U, 0x16U); // Non-zero RET+0x00 commit error!
                    outLen = 24U + 0x40U;
                } else {
                    // Enforce stock egisap::fts_write sequence: 0x218 statfs -> open -> write -> close!
                    uint8_t *fsSb = e->sess->orch.slots[kSlotFs].dma.va;
                    memset(fsSb, 0, 0x5000U);
                    PdxFpRamVfs::wrLe32(fsSb + 0, kFsCmdGetPartitionFreeSize);
                    strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/0.template");
                    (void)e->sess->orch.handleFsListenerLocal(e->sess->orch.slots[kSlotFs]);
                    const int32_t sfRet = static_cast<int32_t>(PdxFpRamVfs::rdLe32(fsSb + 0x0C));
                    const uint64_t sfFree = PdxFpRamVfs::rdLe64(fsSb + 4);
                    if (sfRet != 0 || sfFree < 128ULL + 0x34ULL) {
                        storeLe32(outPay + 16U, kBixTlvTagEnrollRet);
                        storeLe32(outPay + 20U, 0x40U);
                        storeLe32(outPay + 24U + 0x00U, 0x17U);
                        outLen = 24U + 0x40U;
                    } else {
                        memset(fsSb, 0, 0x5000U);
                        PdxFpRamVfs::wrLe32(fsSb + 0, kFsCmdOpen);
                        strcpy(reinterpret_cast<char *>(fsSb + 4), "/data/vendor_de/0/fpdata/0.template");
                        PdxFpRamVfs::wrLe32(fsSb + 0x104, 0x242U);
                        (void)e->sess->orch.handleFsListenerLocal(e->sess->orch.slots[kSlotFs]);
                        const uint32_t fd = PdxFpRamVfs::rdLe32(fsSb + 4);
                        PdxFpRamVfs::wrLe32(fsSb + 0, kFsCmdWrite); PdxFpRamVfs::wrLe32(fsSb + 4, fd);
                        memset(fsSb + 8, 0xEEU, 128U); PdxFpRamVfs::wrLe32(fsSb + 0x4E28, 128U);
                        (void)e->sess->orch.handleFsListenerLocal(e->sess->orch.slots[kSlotFs]);
                        PdxFpRamVfs::wrLe32(fsSb + 0, kFsCmdClose); PdxFpRamVfs::wrLe32(fsSb + 4, fd);
                        (void)e->sess->orch.handleFsListenerLocal(e->sess->orch.slots[kSlotFs]);
                        e->templateStored = true;
                        e->storedFid = 42U;
                        storeLe32(outPay + 16U, kBixTlvTagEnrollRet);
                        storeLe32(outPay + 20U, 0x40U);
                        storeLe32(outPay + 24U + 0x00U, 0U);
                        outLen = 24U + 0x40U;
                    }
                }
            }
        } else if (bixCmd == kBixCmdEnrollClose) {
            e->enrollOpen = false;
        } else if (bixCmd == kBixCmdVerifyStart) {
            // Enforce stock egisap L22101: TLV 0xA1040102 (kBixTlvTagRepoIdType) MUST equal 1!
            const uint32_t bodyBytes = loadLe32(inPay + 4U);
            uint32_t repoIdType = 0U;
            bool isNonCap = false;
            size_t off = 8U;
            while (off + 8U <= 8U + bodyBytes) {
                const uint32_t t = loadLe32(inPay + off);
                const uint32_t l = loadLe32(inPay + off + 4U);
                if (t == kBixTlvTagRepoIdType && l >= 4U) repoIdType = loadLe32(inPay + off + 8U);
                if (t == kBixTlvTagNonCapture && l == 8U) isNonCap = true;
                off += 8U + l;
            }
            if (repoIdType != kFpIdentityType) {
                storeLe32(bo0 + 0x00U, 0U); storeLe64Unaligned(bo0 + 0x04U, 0ULL);
                storeLe32(bo1 + 0x00U, 3U); setOutSz(0U, static_cast<uint32_t>(kEgisChunkHdrBytes)); setOutSz(1U, 4U);
                return r;
            }
            e->verifyOpen = true;
            e->verifyIsNonCapture = isNonCap;
            if (isNonCap) ++e->nonCaptureOpenCnt;
            e->verifyAwaitingFinal = false; e->sensorDetectArmed = false; e->sensorHasTouchIrq = false;
        } else if (bixCmd == kBixCmdVerifyExec) {
            if (!e->spiPowerOn) ++e->cmdsWhileSpiOff;
            const uint32_t sub = loadLe32(inPay);
            if (sub == kBixSubcmdSkipLearn) {
                ++e->verifySkipLearnCnt;
                e->verifyAwaitingFinal = false;
                outLen = 0U;
            } else if (sub == kBixSubcmdCapture) {
                // Enforce egisap st_finalizing(4): must have received 0xFE after prior MATCH!
                if (e->verifyAwaitingFinal) {
                    storeLe32(bo0 + 0x00U, 0U); storeLe64Unaligned(bo0 + 0x04U, 0ULL);
                    storeLe32(bo1 + 0x00U, 1U); setOutSz(0U, static_cast<uint32_t>(kEgisChunkHdrBytes)); setOutSz(1U, 4U);
                    return r;
                }
                storeLe32(outPay + 16U, kBixTlvTagVerifyRvt);
                storeLe32(outPay + 20U, 0x15CU);
                if (e->injectThlOnce) {
                    e->injectThlOnce = false;
                    e->sensorDetectArmed = true;
                    e->sensorHasTouchIrq = false;
                    storeLe32(outPay + 24U + 0x04U, kBixImgNone);
                    storeLe32(outPay + 24U + 0x2CU, kBixFtcDetectArmed);
                } else if (e->verifyTriggerType == 1U && !e->sensorHasTouchIrq) {
                    e->sensorDetectArmed = true;
                    storeLe32(outPay + 24U + 0x04U, kBixImgNone);
                    storeLe32(outPay + 24U + 0x2CU, kBixFtcDetectArmed);
                } else {
                    e->sensorDetectArmed = false;
                    e->sensorHasTouchIrq = false;
                    storeLe32(outPay + 24U + 0x04U, kBixImgNormal);
                    storeLe32(outPay + 24U + 0x2CU, kBixFtcDone);
                }
                outLen = 24U + 0x15CU;
            } else if (sub == kBixSubcmdProcess) {
                storeLe32(outPay + 16U, kBixTlvTagVerifyRvt);
                storeLe32(outPay + 20U, 0x15CU);
                storeLe32(outPay + 24U + 0x04U, kBixImgNormal);
                storeLe32(outPay + 24U + 0x2CU, kBixFtcDone);
                const bool m = (e->templateStored && e->nextVerifyMatches);
                storeLe32(outPay + 24U + 0x38U, m ? kBixFtmMatched : kBixFtmNotMatch);
                outPay[24U + 0x48U] = 0U;
                size_t hOff = 24U + 0x15CU;
                if (m) {
                    e->verifyAwaitingFinal = true;
                    storeLe32(outPay + hOff, kBixTlvTagVerifyHat);
                    storeLe32(outPay + hOff + 4U, kGkHatBytes);
                    memset(outPay + hOff + 8U, 0xABU, kGkHatBytes);
                    outLen = static_cast<uint32_t>(hOff + 8U + kGkHatBytes);
                } else {
                    // Mirror real egisap L8609..8635: appends stale non-zero ATAT even on NO_MATCH!
                    storeLe32(outPay + hOff, kBixTlvTagVerifyHat);
                    storeLe32(outPay + hOff + 4U, kGkHatBytes);
                    memset(outPay + hOff + 8U, 0x55U, kGkHatBytes);
                    outLen = static_cast<uint32_t>(hOff + 8U + kGkHatBytes);
                }
            } else if (sub == kBixSubcmdFingerOff) {
                storeLe32(outPay + 16U, kBixTlvTagVerifyRvt);
                storeLe32(outPay + 20U, 0x15CU);
                storeLe32(outPay + 24U + 0x04U, (e->gpio40Level != 0U) ? kBixImgNormal : kBixImgEmpty);
                storeLe32(outPay + 24U + 0x2CU, kBixFtcDetectArmed);
                outLen = 24U + 0x15CU;
            }
        } else if (bixCmd == kBixCmdVerifyClose) {
            e->verifyOpen = false; e->verifyIsNonCapture = false; e->verifyAwaitingFinal = false;
        } else if (bixCmd == kBixCmdRemoveTemplate) {
            const uint32_t acctTag = loadLe32(inPay + 8U);
            const uint32_t acctIdType = loadLe32(inPay + 16U + 4U);
            const char *acctId = reinterpret_cast<const char *>(inPay + 16U + 0x0DU);
            const bool badUnderscore = (strchr(acctId, '_') != nullptr);
            if (!e->verifyOpen || !e->verifyIsNonCapture || acctTag != kBixTlvTagAccountInfo ||
                acctIdType != kFpIdentityType || badUnderscore) {
                storeLe32(bo0 + 0x00U, 0U);
                storeLe64Unaligned(bo0 + 0x04U, 0ULL);
                storeLe32(bo1 + 0x00U, 3U); // Real egisap requires non-capture 0x0020 + valid account!
                setOutSz(0U, static_cast<uint32_t>(kEgisChunkHdrBytes));
                setOutSz(1U, 4U);
                return r;
            }
            uint8_t *gpSb = e->sess->orch.slots[kSlotGpfs].dma.va;
            memset(gpSb, 0, 0x200U);
            PdxFpRamVfs::wrLe32(gpSb + 0, kGpfsCmdRemoveDirect);
            strcpy(reinterpret_cast<char *>(gpSb + 4), "/data/vendor_de/0/fpdata/0.template");
            (void)e->sess->orch.handleGpfsListenerLocal(e->sess->orch.slots[kSlotGpfs]);
            e->templateStored = false;
            e->storedFid = 0U;
        }

        if (bo0Cap >= kEgisChunkHdrBytes) {
            storeLe32(bo0 + 0x00U, 0U);                    // has_more = 0
            storeLe64Unaligned(bo0 + 0x04U, outLen);       // chunk_bytes
            setOutSz(0U, static_cast<uint32_t>(kEgisChunkHdrBytes + outLen));
        } else {
            setOutSz(0U, 0U);
        }
        storeLe32(bo1 + 0x00U, 0U);                        // taRet = 0
        setOutSz(1U, 4U);
        return r;
    }
    return r;
}

static __attribute__((noinline)) void testFullF2SessionClosedLoop() {
    FullF2MockEnv *env = new FullF2MockEnv();
    TestAllocCtx vfsAlloc = {};
    F2Session *sess = new F2Session();
    env->sess = sess;

    F175HwOps hw = {};
    hw.ctx = env;
    hw.readAhbCbcr     = [](void *c, uint32_t *m, uint32_t *s) {
        const uint32_t v = static_cast<FullF2MockEnv *>(c)->ahbCbcr;
        if (m) *m = v;
        if (s) *s = v;
        return 0;
    };
    hw.voteRailUv      = [](void *c, const char *, uint32_t uv, bool en) {
        static_cast<FullF2MockEnv *>(c)->bob1Mv = (en && uv > 0U) ? (uv / 1000U) : 3400U;
        return 0;
    };
    hw.readBob1Mv      = [](void *c, uint32_t *mv) { *mv = static_cast<FullF2MockEnv *>(c)->bob1Mv; return 0; };
    hw.setPm8550Gpio9  = [](void *c, bool hi) { static_cast<FullF2MockEnv *>(c)->gpio9High = hi; return 0; };
    hw.setTlmmGpio42   = [](void *c, bool hi) { static_cast<FullF2MockEnv *>(c)->gpio42High = hi; return 0; };
    hw.prepGpio40Input = [](void *c) {
        auto *env = static_cast<FullF2MockEnv *>(c);
        env->gpio40PullUp = true;
        env->gpio40IrqArmed = false;
        return 0;
    };
    hw.setGpio40Irq    = [](void *c, bool en, bool, bool levelHigh) {
        auto *env = static_cast<FullF2MockEnv *>(c);
        env->gpio40IrqArmed = en;
        env->gpio40IrqLevelHigh = levelHigh;
        if (!en) env->gpio40PullUp = false;
        else env->gpio40PullUp = true;
        return 0;
    };
    hw.readGpio40Level = [](void *c) { return static_cast<FullF2MockEnv *>(c)->gpio40Level; };
    hw.sleepMs         = [](void *, uint32_t) {};

    F15HalOps f15 = {};
    f15.ctx              = env;
    f15.allocContig      = &mockAllocContig;
    f15.freeContig       = &mockFreeContig;
    f15.smcCall          = &mockSmcCall;
    f15.rpmbReadRo       = [](void *c, const uint8_t *r, uint32_t rl, uint8_t *o, uint32_t ol, uint32_t *s, uint32_t *se) {
        return mockRpmbReadRo(&static_cast<FullF2MockEnv *>(c)->rpmbHw, r, rl, o, ol, s, se);
    };
    f15.rpmbSetWriteGate = [](void *c, uint32_t m, bool en) {
        return mockRpmbSetGate(&static_cast<FullF2MockEnv *>(c)->rpmbHw, m, en);
    };
    f15.rpmbWriteGk      = [](void *c, const uint8_t *f, uint32_t ns, uint32_t rw, uint8_t *o, uint32_t *s, uint32_t *se) {
        return mockRpmbWriteGk(&static_cast<FullF2MockEnv *>(c)->rpmbHw, f, ns, rw, o, s, se);
    };

    // Fake stock TA buffer: wait, runGate1LoadEgisap validates stock SHA-256!
    // Read actual stock egisap.mbn from $PDX_EGISAP_MBN if present,
    // otherwise test everything via direct mock where available!
    const char *mbn_env = getenv("PDX_EGISAP_MBN");
  FILE *fp = mbn_env ? fopen(mbn_env, "rb") : nullptr;
    if (fp) {
        uint8_t *taBuf = static_cast<uint8_t *>(malloc(kStockEgisapBytes));
        const size_t nr = fread(taBuf, 1, kStockEgisapBytes, fp);
        fclose(fp);
        EXPECT_EQ(nr, kStockEgisapBytes);

        // 5.1 Init session
        const int initRc = sess->initSession(hw, f15, makeTestVfsOps(&vfsAlloc), taBuf, kStockEgisapBytes,
                                             nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, true);
        if (initRc != 0) {
            fprintf(stderr, "DBG initRc=%d stage=%s pwrRc=%d g1=%d g2km=%d g2tr=%d g2ret=%d taRet=%d\n",
                    initRc, sess->lastStage, sess->pwr.powerUpRc, sess->orch.gate1Rc,
                    sess->orch.gate2Km205Rc, sess->orch.gate2EgisTransportRc,
                    sess->orch.gate2InitHmacRet, sess->lastTaRet);
        }
        EXPECT_EQ(initRc, 0);
        EXPECT_TRUE(sess->initialized);
        EXPECT_EQ(env->bob1Mv, 3800U);
        EXPECT_TRUE(env->hmacInitialized);
        EXPECT_EQ(sess->preEnrollChallenge, env->preEnrollChal);
        EXPECT_EQ(sess->sensorSubtype, kSensorSubtypeEc617);
        EXPECT_TRUE(!sess->orch.rpmbWriteGateActive);

        // 5.2 GK Enroll -> opens gate for block 124 ONLY, closes immediately after!
        EXPECT_EQ(sess->gkEnroll(), 0);
        EXPECT_TRUE(sess->hasGkHandle);
        EXPECT_TRUE(!sess->orch.rpmbWriteGateActive);
        EXPECT_TRUE(!env->rpmbHw.hwGateArmed);
        EXPECT_EQ(env->rpmbHw.writeCallCnt, 1U);
        EXPECT_EQ(sess->orch.rpmb.writeMinBlock, 124U);
        EXPECT_EQ(sess->orch.rpmb.writeMaxBlock, 124U);

        // Export & re-import handle
        uint8_t expH[kGkHandleBytes] = {};
        EXPECT_EQ(sess->getGkHandle(expH, sizeof(expH)), 0);
        EXPECT_EQ(memcmp(expH, env->gkHandle, kGkHandleBytes), 0);
        EXPECT_EQ(sess->setGkHandle(expH, sizeof(expH)), 0);

        // 5.3 GK Verify -> 69 B HAT
        EXPECT_EQ(sess->gkVerify(), 0);
        EXPECT_TRUE(sess->hasGkHat);
        EXPECT_TRUE(!sess->orch.rpmbWriteGateActive);

        // 5.4 Enroll start (sets 0x01084004=1 WOT trigger) -> WOT arm -> THL re-arm -> dup 0xFE -> 2 good steps -> commit!
        EXPECT_EQ(sess->enrollStart(), 0);
        EXPECT_EQ(sess->lastTrigRc, 0);
        EXPECT_EQ(env->enrollTriggerType, 1U);
        EXPECT_EQ(sess->nextEnrollFid, 42U);

        // 5.4a Refuse WOT arm with -EBUSY if GPIO 40 is already HIGH (no storm!)
        env->gpio40Level = 1U;
        EXPECT_EQ(sess->enrollStep(F2SubCmd::EnrollStepArm), kFpErrBusy);
        EXPECT_TRUE(!env->gpio40IrqArmed);
        EXPECT_TRUE(!sess->lastEnroll.wotArmed);
        env->gpio40Level = 0U;

        // 5.4b Clean WOT arm: 0x0011(1) -> ftc=2, img=0 -> 0x8004(0) SPI OFF + GPIO 40 LEVEL_HIGH armed + ZERO cmds while SPI off!
        EXPECT_EQ(sess->enrollStep(F2SubCmd::EnrollStepArm), 0);
        EXPECT_TRUE(sess->lastEnroll.hasRet);
        EXPECT_EQ(sess->lastEnroll.ftc, kBixFtcDetectArmed);
        EXPECT_EQ(sess->lastEnroll.imgStatus, kBixImgNone);
        EXPECT_TRUE(sess->lastEnroll.wotArmed);
        EXPECT_TRUE(sess->sessionWotWaiting);
        EXPECT_TRUE(!env->spiPowerOn);
        EXPECT_TRUE(env->gpio40IrqArmed && env->gpio40IrqLevelHigh);
        EXPECT_EQ(env->cmdsWhileSpiOff, 0U);

        // 5.4c THL recalibration on wakeup -> auto re-arms WOT (SPI OFF + GPIO 40 LEVEL_HIGH)
        env->injectThlOnce = true;
        EXPECT_EQ(sess->enrollStep(F2SubCmd::EnrollStepAuto), 0);
        EXPECT_TRUE(sess->lastEnroll.wotArmed);
        EXPECT_EQ(sess->lastEnroll.ftc, kBixFtcDetectArmed);
        EXPECT_TRUE(!env->spiPowerOn);
        EXPECT_TRUE(env->gpio40IrqArmed);
        EXPECT_EQ(env->cmdsWhileSpiOff, 0U);

        // 5.4d Real touch #1 -> duplicate (ftx=2) -> must send 0x0011(0xFE) ack!
        env->sensorHasTouchIrq = true;
        env->injectDupOnce = true;
        EXPECT_EQ(sess->enrollStep(F2SubCmd::EnrollStepAuto), 0);
        EXPECT_TRUE(!sess->lastEnroll.wotArmed);
        EXPECT_EQ(sess->lastEnroll.ftc, kBixFtcDone);
        EXPECT_EQ(sess->lastEnroll.ftx, kBixFtxDuplicate);
        EXPECT_EQ(env->enrollDupAckCnt, 1U);
        EXPECT_TRUE(env->spiPowerOn);
        EXPECT_TRUE(!env->gpio40IrqArmed);

        // 5.4e Real finger-off check (0x0011(2))
        EXPECT_EQ(sess->enrollStep(F2SubCmd::EnrollStepOff), 0);
        EXPECT_TRUE(f2IsFingerOffImg(sess->lastEnroll.imgStatus));

        // 5.4f Commit RET+0x00 error propagation check (must NEVER report committed=true on non-zero RET err!)
        env->injectCommitErrOnce = true;
        EXPECT_EQ(sess->enrollStep(F2SubCmd::EnrollStepCommit), kFpErrProto);
        EXPECT_TRUE(!sess->lastEnroll.committed);
        EXPECT_EQ(sess->lastEnroll.commitErr, 0x16);

        // 5.4g WOT arm -> touch #2 (50%) -> WOT arm -> touch #3 (100% + commit via 0x218 statfs writes template to RAM VFS!)
        EXPECT_EQ(sess->enrollStep(F2SubCmd::EnrollStepArm), 0);
        EXPECT_TRUE(sess->lastEnroll.wotArmed && !env->spiPowerOn);
        env->sensorHasTouchIrq = true;
        EXPECT_EQ(sess->enrollStep(F2SubCmd::EnrollStepAuto), 0);
        EXPECT_EQ(sess->lastEnroll.pct, 50U);
        EXPECT_TRUE(!sess->lastEnroll.committed);

        EXPECT_EQ(sess->enrollStep(F2SubCmd::EnrollStepArm), 0);
        EXPECT_TRUE(sess->lastEnroll.wotArmed && !env->spiPowerOn);
        env->sensorHasTouchIrq = true;
        EXPECT_EQ(sess->enrollStep(F2SubCmd::EnrollStepAuto), 0);
        EXPECT_EQ(sess->lastEnroll.pct, 100U);
        EXPECT_TRUE(sess->lastEnroll.committed);
        EXPECT_EQ(sess->lastEnroll.commitErr, 0);
        EXPECT_EQ(sess->lastEnroll.fid, 42U);
        EXPECT_EQ(sess->vfs.stats().fileCount, 1U);
        EXPECT_TRUE(sess->vfs.stats().statFsOps >= 1U);
        EXPECT_EQ(sess->vfs.stats().unkFsCmdCnt, 0U);
        EXPECT_EQ(sess->enrollEnd(), 0);
        EXPECT_EQ(env->cmdsWhileSpiOff, 0U);

        EXPECT_EQ(sess->listTemplates(), 0);
        EXPECT_EQ(sess->regTable.count, 1U);
        EXPECT_EQ(sess->regTable.fids[0], 42U);

        // 5.5 Verify WOT arm -> MATCH #1 (0xFE advances st_finalizing->st_wait!) -> WOT arm -> MATCH #2 -> NO_MATCH -> STRICTLY wc_delta==0!
        const uint32_t wcBeforeVerify = env->rpmbWc;
        const uint32_t wrBeforeVerify = env->rpmbHw.writeCallCnt;
        EXPECT_EQ(sess->verifyStart(), 0);
        EXPECT_EQ(sess->lastTrigRc, 0);
        EXPECT_EQ(env->verifyTriggerType, 1U);
        EXPECT_EQ(env->verifyOpId, env->preEnrollChal);

        // WOT arm for verify
        EXPECT_EQ(sess->verifyStep(F2SubCmd::VerifyStepArm), 0);
        EXPECT_TRUE(sess->lastVerify.hasRvt);
        EXPECT_EQ(sess->lastVerify.ftc, kBixFtcDetectArmed);
        EXPECT_EQ(sess->lastVerify.imgStatus, kBixImgNone);
        EXPECT_TRUE(sess->lastVerify.wotArmed);
        EXPECT_TRUE(!env->spiPowerOn);
        EXPECT_TRUE(env->gpio40IrqArmed && env->gpio40IrqLevelHigh);

        // Touch -> MATCH #1 (verifies 0x0021(0xFE) sent so trial #2 works in same 0x0020 session!)
        env->sensorHasTouchIrq = true;
        env->nextVerifyMatches = true;
        EXPECT_EQ(sess->verifyStep(F2SubCmd::VerifyStepAuto), 0);
        EXPECT_TRUE(sess->lastVerify.matched);
        EXPECT_EQ(sess->lastVerify.matchedFid, 42U);
        EXPECT_TRUE(sess->lastVerify.hasHat && sess->lastVerify.hatNonZero);
        EXPECT_EQ(env->verifySkipLearnCnt, 1U);
        EXPECT_TRUE(!env->verifyAwaitingFinal);

        // Finger off + WOT arm -> MATCH #2 (proves FSM returned to st_wait!)
        EXPECT_EQ(sess->verifyStep(F2SubCmd::VerifyStepOff), 0);
        EXPECT_TRUE(f2IsFingerOffImg(sess->lastVerify.imgStatus));
        EXPECT_EQ(sess->verifyStep(F2SubCmd::VerifyStepArm), 0);
        EXPECT_TRUE(sess->lastVerify.wotArmed && !env->spiPowerOn);
        env->sensorHasTouchIrq = true;
        env->nextVerifyMatches = true;
        EXPECT_EQ(sess->verifyStep(F2SubCmd::VerifyStepAuto), 0);
        EXPECT_TRUE(sess->lastVerify.matched);
        EXPECT_EQ(env->verifySkipLearnCnt, 2U);

        // WOT arm -> NO_MATCH (does NOT send 0xFE, MUST suppress stale ATAT, preserves cap_img/cap_ftc!)
        EXPECT_EQ(sess->verifyStep(F2SubCmd::VerifyStepArm), 0);
        EXPECT_TRUE(sess->lastVerify.wotArmed && !env->spiPowerOn);
        env->sensorHasTouchIrq = true;
        env->nextVerifyMatches = false;
        EXPECT_EQ(sess->verifyStep(F2SubCmd::VerifyStepAuto), 0);
        EXPECT_TRUE(!sess->lastVerify.matched);
        EXPECT_EQ(sess->lastVerify.ftm, kBixFtmNotMatch);
        EXPECT_TRUE(!sess->lastVerify.hasHat && !sess->lastVerify.hatNonZero && sess->lastVerify.hatLen == 0U);
        EXPECT_EQ(sess->lastVerify.capImg, kBixImgNormal);
        EXPECT_EQ(sess->lastVerify.capFtc, kBixFtcDone);
        EXPECT_EQ(sess->lastVerify.matchErr, 0);
        EXPECT_EQ(env->verifySkipLearnCnt, 2U);

        EXPECT_EQ(sess->verifyEnd(), 0);
        EXPECT_EQ(env->rpmbWc, wcBeforeVerify);
        EXPECT_EQ(env->rpmbHw.writeCallCnt, wrBeforeVerify);
        EXPECT_EQ(env->cmdsWhileSpiOff, 0U);

        // 5.6 Delete template via non-capture 0x0020 + 0x3003 + 0x002F -> GPFS removes file -> count==0, wc_delta==0
        uint32_t delCnt = 0;
        const uint32_t ncBefore = env->nonCaptureOpenCnt;
        EXPECT_EQ(sess->deleteTemplates(42U, false, &delCnt), 0);
        EXPECT_EQ(delCnt, 1U);
        EXPECT_EQ(env->nonCaptureOpenCnt, ncBefore + 1U);
        EXPECT_EQ(sess->regTable.count, 0U);
        EXPECT_EQ(sess->vfs.stats().fileCount, 0U);
        EXPECT_EQ(env->rpmbWc, wcBeforeVerify);
        // Deleting again on empty DB still cleanly runs non-capture 0x0020 -> 0x002F with deleted==0!
        EXPECT_EQ(sess->deleteTemplates(42U, false, &delCnt), 0);
        EXPECT_EQ(delCnt, 0U);
        EXPECT_EQ(env->nonCaptureOpenCnt, ncBefore + 2U);
        EXPECT_EQ(sess->regTable.count, 0U);

        // 5.7 VBT fault injection (> 0xD5) on verifyStart -> immediate abort & close!
        env->injectVbt = 0xD6U;
        EXPECT_EQ(sess->verifyStart(), kFpErrIo);
        EXPECT_TRUE(!sess->verifyActive);
        env->injectVbt = 0x42U;

        // 5.8 Disarm(clear=true) -> 3400 mV, GPIO 40 PULL_DOWN, 0 DMA leaks, 0 VFS heap leaks, secrets scrubbed!
        EXPECT_EQ(sess->disarm(true), 0);
        EXPECT_EQ(env->bob1Mv, 3400U);
        EXPECT_TRUE(!env->gpio9High);
        EXPECT_TRUE(!env->gpio42High);
        EXPECT_TRUE(!env->gpio40PullUp);
        EXPECT_EQ(env->liveDma, 0U);
        EXPECT_EQ(vfsAlloc.liveAllocs, 0ULL);
        EXPECT_TRUE(!sess->hasGkHandle && !sess->hasGkHat);
        uint8_t secretOr = 0;
        for (size_t i = 0; i < kGkHandleBytes; ++i) secretOr |= sess->gkHandle[i];
        for (size_t i = 0; i < kGkHatBytes; ++i) secretOr |= sess->gkHat[i];
        EXPECT_EQ(secretOr, 0U);

        free(taBuf);
    } else {
        fprintf(stderr, "NOTE: PDX_EGISAP_MBN not set; skipped proprietary egisap.mbn mock TA test\n");
    }

    delete sess;
    delete env;
}

int main() {
    testRamVfs();
    testRpmbWriteGuard();
    testGatekeeperCbor();
    testBixF2Codecs();
    testFullF2SessionClosedLoop();
    printf("NM-FP-F2 UNIT TESTS: pass=%d fail=%d -> %s\n",
           gPass, gFail, (gFail == 0) ? "ALL_PASS" : "FAILED");
    return (gFail == 0) ? 0 : 1;
}
