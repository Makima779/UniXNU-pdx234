// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 NM-FP-F2: Pure-RAM heap-backed unified VFS for QSEE FS (0x0a) and GPFS (0x7000) listeners.
//
// HARD INVARIANTS:
//   1. ZERO UFS / persistent storage writes (data_persist remains mode=0).
//   2. Strictly bounded heap quota (default 4 MiB), max 64 files, max 2 MiB single file.
//   3. Strict path canonicalization rejecting "..", empty paths, non-NUL strings, control chars.
//   4. Unified backing store shared by FS (0x0a) and GPFS (0x7000) so egisap.mbn fts_read/fts_write
//      (0x0a POSIX open/read/write/fsync/close) and fts_remove (0x7000 GPFS remove) see one namespace.
//   5. All deleted/reset file buffers are secure-zeroed before free (zero template residue in RAM).
//   6. Single-function stack frame strictly <= 1 KiB (no large stack arrays).

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace pdxfp {

// POSIX errno values returned to QSEE FS (0x0a) and GPFS (0x7000) callers
static constexpr int32_t kVfsErrnoPerm     = 1;
static constexpr int32_t kVfsErrnoNoEnt    = 2;
static constexpr int32_t kVfsErrnoBadf     = 9;
static constexpr int32_t kVfsErrnoNoMem    = 12;
static constexpr int32_t kVfsErrnoAcces    = 13;
static constexpr int32_t kVfsErrnoExist    = 17;
static constexpr int32_t kVfsErrnoNotDir   = 20;
static constexpr int32_t kVfsErrnoIsDir    = 21;
static constexpr int32_t kVfsErrnoInval    = 22;
static constexpr int32_t kVfsErrnoMFile    = 24;
static constexpr int32_t kVfsErrnoNoSpc    = 28;
static constexpr int32_t kVfsErrnoNoSys    = 38;
static constexpr int32_t kVfsErrnoNotEmpty = 39;

// Linux arm64 open() flags (matching libdrmfs.so)
static constexpr uint32_t kVfsOAccMode = 0x0003U;
static constexpr uint32_t kVfsORdOnly  = 0x0000U;
static constexpr uint32_t kVfsOWrOnly  = 0x0001U;
static constexpr uint32_t kVfsORdWr    = 0x0002U;
static constexpr uint32_t kVfsOCreat   = 0x0040U;
static constexpr uint32_t kVfsOExcl    = 0x0080U;
static constexpr uint32_t kVfsOTrunc   = 0x0200U;
static constexpr uint32_t kVfsOAppend  = 0x0400U;

// QSEE FS (0x0a) opcodes verified from libdrmfs.so @ 0x3270 jump table (0x202..0x21D)
static constexpr uint32_t kFsCmdOpen                 = 0x202U;
static constexpr uint32_t kFsCmdOpenAt               = 0x203U;
static constexpr uint32_t kFsCmdUnlinkAt             = 0x204U;
static constexpr uint32_t kFsCmdFcntl                = 0x205U;
static constexpr uint32_t kFsCmdCreat                = 0x206U;
static constexpr uint32_t kFsCmdRead                 = 0x207U;
static constexpr uint32_t kFsCmdWrite                = 0x208U;
static constexpr uint32_t kFsCmdClose                = 0x209U;
static constexpr uint32_t kFsCmdLseek                = 0x20AU;
static constexpr uint32_t kFsCmdLink                 = 0x20BU;
static constexpr uint32_t kFsCmdUnlink               = 0x20CU;
static constexpr uint32_t kFsCmdRmdir                = 0x20DU; // rmdir_h (recursive)
static constexpr uint32_t kFsCmdFstat                = 0x20EU;
static constexpr uint32_t kFsCmdLstat                = 0x20FU;
static constexpr uint32_t kFsCmdMkdir                = 0x210U; // mkdir -p (0 if exists)
static constexpr uint32_t kFsCmdTestDir              = 0x211U; // file_testdir (0 if dir exists)
static constexpr uint32_t kFsCmdTelldir              = 0x212U; // unsupported (-1)
static constexpr uint32_t kFsCmdRemove               = 0x213U; // file_remove (file or recursive dir)
static constexpr uint32_t kFsCmdChownMod             = 0x214U; // file_dir_chown_mod (no-op 0)
static constexpr uint32_t kFsCmdFsync                = 0x216U;
static constexpr uint32_t kFsCmdRename               = 0x217U; // rename(old, new)
static constexpr uint32_t kFsCmdGetPartitionFreeSize = 0x218U; // statfs: {u32 cmd, u64 free_bytes, i32 ret}
static constexpr uint32_t kFsCmdOpenDir              = 0x219U; // {u32 cmd, u64 dirptr, i32 ret}
static constexpr uint32_t kFsCmdReadDir              = 0x21AU; // 0x11B B rsp (ret @ +0x117)
static constexpr uint32_t kFsCmdCloseDir             = 0x21BU; // u64 dirptr req -> i32 ret
static constexpr uint32_t kFsCmdGetErrno             = 0x21CU;

// QSEE GPFS (0x7000) opcodes verified from libdrmfs.so @ 0x32a8 / 0x79b4..0x8924
static constexpr uint32_t kGpfsCmdReadDirect    = 0U;
static constexpr uint32_t kGpfsCmdWriteDirect   = 1U;
static constexpr uint32_t kGpfsCmdRemoveDirect  = 2U;
static constexpr uint32_t kGpfsCmdRenameDirect  = 3U;
static constexpr uint32_t kGpfsCmdReadData      = 4U;
static constexpr uint32_t kGpfsCmdWriteData     = 5U;
static constexpr uint32_t kGpfsCmdRemoveData    = 6U;
static constexpr uint32_t kGpfsCmdRenameData    = 7U;
static constexpr uint32_t kGpfsCmdReadPersist   = 8U;
static constexpr uint32_t kGpfsCmdWritePersist  = 9U;
static constexpr uint32_t kGpfsCmdRemovePersist = 10U;
static constexpr uint32_t kGpfsCmdRenamePersist = 11U;
static constexpr uint32_t kGpfsCmdVersion       = 12U;

struct RamVfsAllocOps {
    void *ctx = nullptr;
    void *(*alloc)(void *ctx, size_t bytes) = nullptr;
    void  (*free)(void *ctx, void *ptr, size_t bytes) = nullptr;
};

struct RamVfsStats {
    uint32_t fileCount = 0;
    uint32_t openFdCount = 0;
    uint32_t dirCount = 0;
    uint32_t usedBytes = 0;
    uint32_t allocBytes = 0;
    uint32_t quotaBytes = 0;
    uint32_t fsOps = 0;
    uint32_t gpfsOps = 0;
    uint32_t statFsOps = 0;
    uint32_t errOps = 0;
    uint32_t pathRejectCnt = 0;
    uint32_t quotaRejectCnt = 0;
    uint32_t unkFsCmdCnt = 0;
    uint32_t lastUnkFsCmd = 0;
    uint32_t unkGpfsCmdCnt = 0;
    uint32_t lastUnkGpfsCmd = 0;
    int32_t  lastErrno = 0;
};

struct PdxFpRamVfs {
    static constexpr size_t   kMaxFiles           = 64U;
    static constexpr size_t   kMaxOpenFds         = 16U;
    static constexpr size_t   kMaxOpenDirs        = 4U;
    static constexpr size_t   kMaxCustomDirs      = 32U;
    static constexpr size_t   kMaxPathBytes       = 256U;
    static constexpr size_t   kMaxSingleFileBytes = 2U * 1024U * 1024U; // Covers egisap fts_write 0x179800 B max
    static constexpr size_t   kDefaultQuotaBytes  = 4U * 1024U * 1024U; // Pure-RAM heap cap (0 UFS writes)
    static constexpr uint32_t kFsMaxIoBytes       = 20000U;   // 0x4e20 (libdrmfs.so)
    static constexpr size_t   kFsMinSbBytes       = 0x4E48U;  // 20040 B
    static constexpr uint32_t kGpfsMaxIoBytes     = 512000U;  // 0x7d000 (libdrmfs.so)
    static constexpr size_t   kGpfsMinSbBytes     = 0x7E000U;
    static constexpr int32_t  kFdBase             = 10;
    static constexpr int32_t  kDirBase            = 100;

    struct FileEntry {
        bool     used = false;
        bool     unlinked = false;
        uint32_t ino = 0;
        uint32_t openRefs = 0;
        uint8_t *data = nullptr;
        size_t   size = 0;
        size_t   cap = 0;
        char     path[kMaxPathBytes] = {};
    };

    struct OpenFd {
        bool     used = false;
        int32_t  fileIdx = -1;
        uint32_t flags = 0;
        size_t   offset = 0;
    };

    struct OpenDir {
        bool     used = false;
        uint32_t cursor = 0;
        char     path[kMaxPathBytes] = {};
    };

    struct CustomDir {
        bool used = false;
        char path[kMaxPathBytes] = {};
    };

    RamVfsAllocOps allocOps = {};
    size_t         quotaBytes = kDefaultQuotaBytes;
    size_t         usedBytes = 0;
    size_t         allocBytes = 0;
    uint32_t       nextIno = 1000U;
    uint32_t       fsOps = 0;
    uint32_t       gpfsOps = 0;
    uint32_t       statFsOps = 0;
    uint32_t       errOps = 0;
    uint32_t       pathRejectCnt = 0;
    uint32_t       quotaRejectCnt = 0;
    uint32_t       unkFsCmdCnt = 0;
    uint32_t       lastUnkFsCmd = 0;
    uint32_t       unkGpfsCmdCnt = 0;
    uint32_t       lastUnkGpfsCmd = 0;
    int32_t        lastErrno = 0;

    FileEntry      files[kMaxFiles] = {};
    OpenFd         fds[kMaxOpenFds] = {};
    OpenDir        openDirs[kMaxOpenDirs] = {};
    CustomDir      customDirs[kMaxCustomDirs] = {};

    static inline uint32_t rdLe32(const uint8_t *p) {
        return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
    }

    static inline uint64_t rdLe64(const uint8_t *p) {
        return uint64_t(rdLe32(p)) | (uint64_t(rdLe32(p + 4)) << 32);
    }

    static inline void wrLe16(uint8_t *p, uint16_t v) {
        p[0] = static_cast<uint8_t>(v & 0xFFU);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    }

    static inline void wrLe32(uint8_t *p, uint32_t v) {
        p[0] = static_cast<uint8_t>(v & 0xFFU);
        p[1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
        p[2] = static_cast<uint8_t>((v >> 16) & 0xFFU);
        p[3] = static_cast<uint8_t>((v >> 24) & 0xFFU);
    }

    static inline void wrLe64(uint8_t *p, uint64_t v) {
        wrLe32(p, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
        wrLe32(p + 4, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFULL));
    }

    static inline void secureZero(void *ptr, size_t len) {
        if (!ptr || len == 0) return;
        volatile uint8_t *vp = static_cast<volatile uint8_t *>(ptr);
        for (size_t i = 0; i < len; ++i) vp[i] = 0U;
    }

    void init(const RamVfsAllocOps &ops, size_t quota = kDefaultQuotaBytes) {
        reset();
        allocOps = ops;
        quotaBytes = (quota == 0 || quota > 8U * 1024U * 1024U) ? kDefaultQuotaBytes : quota;
        seedDefaultDirs();
    }

    void reset() {
        for (size_t i = 0; i < kMaxFiles; ++i) {
            freeFileEntry(files[i]);
        }
        memset(fds, 0, sizeof(fds));
        for (size_t i = 0; i < kMaxOpenFds; ++i) fds[i].fileIdx = -1;
        memset(openDirs, 0, sizeof(openDirs));
        memset(customDirs, 0, sizeof(customDirs));
        usedBytes = 0;
        allocBytes = 0;
        nextIno = 1000U;
        fsOps = 0;
        gpfsOps = 0;
        statFsOps = 0;
        errOps = 0;
        pathRejectCnt = 0;
        quotaRejectCnt = 0;
        unkFsCmdCnt = 0;
        lastUnkFsCmd = 0;
        unkGpfsCmdCnt = 0;
        lastUnkGpfsCmd = 0;
        lastErrno = 0;
    }

    void seedDefaultDirs() {
        static const char *const kPreDirs[] = {
            "/",
            "/data",
            "/data/vendor",
            "/data/vendor/tzstorage",
            "/data/vendor_de",
            "/data/vendor_de/0",
            "/data/vendor_de/0/fpdata",
            "/mnt",
            "/mnt/vendor",
            "/mnt/vendor/persist",
            "/mnt/vendor/persist/data",
        };
        for (size_t i = 0; i < sizeof(kPreDirs) / sizeof(kPreDirs[0]) && i < kMaxCustomDirs; ++i) {
            customDirs[i].used = true;
            const size_t n = strlen(kPreDirs[i]);
            memcpy(customDirs[i].path, kPreDirs[i], n + 1U);
        }
    }

    RamVfsStats stats() const {
        RamVfsStats st = {};
        for (size_t i = 0; i < kMaxFiles; ++i) {
            if (files[i].used && !files[i].unlinked) ++st.fileCount;
        }
        for (size_t i = 0; i < kMaxOpenFds; ++i) {
            if (fds[i].used) ++st.openFdCount;
        }
        for (size_t i = 0; i < kMaxCustomDirs; ++i) {
            if (customDirs[i].used) ++st.dirCount;
        }
        st.usedBytes      = static_cast<uint32_t>(usedBytes);
        st.allocBytes     = static_cast<uint32_t>(allocBytes);
        st.quotaBytes     = static_cast<uint32_t>(quotaBytes);
        st.fsOps          = fsOps;
        st.gpfsOps        = gpfsOps;
        st.statFsOps      = statFsOps;
        st.errOps         = errOps;
        st.pathRejectCnt  = pathRejectCnt;
        st.quotaRejectCnt = quotaRejectCnt;
        st.unkFsCmdCnt    = unkFsCmdCnt;
        st.lastUnkFsCmd   = lastUnkFsCmd;
        st.unkGpfsCmdCnt  = unkGpfsCmdCnt;
        st.lastUnkGpfsCmd = lastUnkGpfsCmd;
        st.lastErrno      = lastErrno;
        return st;
    }

    // Strict canonicalizer: rejects empty, missing NUL, control chars, backslash, or ".." traversal.
    bool canonicalizePath(const char *raw, size_t maxRaw, const char *prefix,
                          char *out, size_t outCap) {
        if (!raw || !out || outCap < 4U || maxRaw == 0U) {
            ++pathRejectCnt;
            return false;
        }
        size_t rawLen = 0;
        bool foundNul = false;
        for (size_t i = 0; i < maxRaw; ++i) {
            if (raw[i] == '\0') {
                foundNul = true;
                rawLen = i;
                break;
            }
        }
        if (!foundNul || rawLen == 0U) {
            ++pathRejectCnt;
            return false;
        }
        for (size_t i = 0; i < rawLen; ++i) {
            const unsigned char c = static_cast<unsigned char>(raw[i]);
            if (c < 0x20U || c == 0x7FU || c == '\\') {
                ++pathRejectCnt;
                return false;
            }
        }

        char joined[kMaxPathBytes] = {};
        size_t jlen = 0;
        if (prefix && prefix[0] != '\0') {
            const size_t plen = strlen(prefix);
            if (plen >= sizeof(joined)) {
                ++pathRejectCnt;
                return false;
            }
            memcpy(joined, prefix, plen);
            jlen = plen;
            if (jlen > 0 && joined[jlen - 1U] != '/' && raw[0] != '/') {
                if (jlen + 1U >= sizeof(joined)) {
                    ++pathRejectCnt;
                    return false;
                }
                joined[jlen++] = '/';
            }
        }
        if (jlen + rawLen >= sizeof(joined)) {
            ++pathRejectCnt;
            return false;
        }
        memcpy(joined + jlen, raw, rawLen);
        jlen += rawLen;
        joined[jlen] = '\0';

        size_t olen = 0;
        size_t i = 0;
        while (i < jlen) {
            while (i < jlen && joined[i] == '/') ++i;
            if (i >= jlen) break;
            const size_t segStart = i;
            while (i < jlen && joined[i] != '/') ++i;
            const size_t segLen = i - segStart;
            if (segLen == 1U && joined[segStart] == '.') {
                continue;
            }
            if (segLen == 2U && joined[segStart] == '.' && joined[segStart + 1U] == '.') {
                ++pathRejectCnt;
                return false;
            }
            if (olen + 1U + segLen >= outCap) {
                ++pathRejectCnt;
                return false;
            }
            out[olen++] = '/';
            memcpy(out + olen, joined + segStart, segLen);
            olen += segLen;
        }
        if (olen == 0U) {
            out[0] = '/';
            out[1] = '\0';
        } else {
            out[olen] = '\0';
        }
        return true;
    }

    int findFile(const char *canon) const {
        if (!canon) return -1;
        for (size_t i = 0; i < kMaxFiles; ++i) {
            if (files[i].used && !files[i].unlinked && strcmp(files[i].path, canon) == 0) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    bool isDirPath(const char *canon) const {
        if (!canon) return false;
        if (strcmp(canon, "/") == 0) return true;
        for (size_t i = 0; i < kMaxCustomDirs; ++i) {
            if (customDirs[i].used && strcmp(customDirs[i].path, canon) == 0) return true;
        }
        const size_t clen = strlen(canon);
        for (size_t i = 0; i < kMaxFiles; ++i) {
            if (!files[i].used || files[i].unlinked) continue;
            if (strncmp(files[i].path, canon, clen) == 0 && files[i].path[clen] == '/') return true;
        }
        return false;
    }

    int allocFileSlot(const char *canon) {
        if (!canon || strcmp(canon, "/") == 0) {
            lastErrno = kVfsErrnoIsDir;
            return -1;
        }
        for (size_t i = 0; i < kMaxFiles; ++i) {
            if (!files[i].used) {
                files[i].used = true;
                files[i].unlinked = false;
                files[i].ino = nextIno++;
                files[i].openRefs = 0;
                files[i].data = nullptr;
                files[i].size = 0;
                files[i].cap = 0;
                const size_t n = strlen(canon);
                memcpy(files[i].path, canon, n + 1U);
                return static_cast<int>(i);
            }
        }
        ++quotaRejectCnt;
        lastErrno = kVfsErrnoNoSpc;
        return -1;
    }

    void freeFileEntry(FileEntry &f) {
        if (f.data && f.cap > 0) {
            secureZero(f.data, f.cap);
            if (allocOps.free) allocOps.free(allocOps.ctx, f.data, f.cap);
        }
        if (usedBytes >= f.size) usedBytes -= f.size; else usedBytes = 0;
        if (allocBytes >= f.cap) allocBytes -= f.cap; else allocBytes = 0;
        f.used = false;
        f.unlinked = false;
        f.ino = 0;
        f.openRefs = 0;
        f.data = nullptr;
        f.size = 0;
        f.cap = 0;
        secureZero(f.path, sizeof(f.path));
    }

    int ensureFileCap(FileEntry &f, size_t needed) {
        if (needed <= f.cap) return 0;
        if (needed > kMaxSingleFileBytes) {
            ++quotaRejectCnt;
            lastErrno = kVfsErrnoNoSpc;
            return -1;
        }
        if (!allocOps.alloc || !allocOps.free) {
            lastErrno = kVfsErrnoNoMem;
            return -1;
        }
        size_t newCap = (needed + 4095U) & ~size_t(4095U);
        if (newCap < 4096U) newCap = 4096U;
        if (newCap > kMaxSingleFileBytes) newCap = kMaxSingleFileBytes;
        const size_t addCap = newCap - f.cap;
        if (allocBytes + addCap > quotaBytes) {
            newCap = needed;
            const size_t exactAdd = newCap - f.cap;
            if (allocBytes + exactAdd > quotaBytes) {
                ++quotaRejectCnt;
                lastErrno = kVfsErrnoNoSpc;
                return -1;
            }
        }
        uint8_t *nbuf = static_cast<uint8_t *>(allocOps.alloc(allocOps.ctx, newCap));
        if (!nbuf) {
            lastErrno = kVfsErrnoNoMem;
            return -1;
        }
        memset(nbuf, 0, newCap);
        if (f.data && f.size > 0) {
            memcpy(nbuf, f.data, f.size);
        }
        if (f.data && f.cap > 0) {
            secureZero(f.data, f.cap);
            allocOps.free(allocOps.ctx, f.data, f.cap);
            allocBytes -= f.cap;
        }
        f.data = nbuf;
        f.cap = newCap;
        allocBytes += newCap;
        return 0;
    }

    void truncateFile(FileEntry &f) {
        if (f.data && f.size > 0) {
            secureZero(f.data, f.size);
        }
        if (usedBytes >= f.size) usedBytes -= f.size; else usedBytes = 0;
        f.size = 0;
    }

    int writeFileAt(FileEntry &f, size_t offset, const uint8_t *src, size_t len) {
        if (len == 0U) return 0;
        if (offset > kMaxSingleFileBytes || len > kMaxSingleFileBytes - offset) {
            ++quotaRejectCnt;
            lastErrno = kVfsErrnoNoSpc;
            return -1;
        }
        const size_t endPos = offset + len;
        if (ensureFileCap(f, endPos) != 0) return -1;
        if (offset > f.size) {
            memset(f.data + f.size, 0, offset - f.size);
        }
        memcpy(f.data + offset, src, len);
        if (endPos > f.size) {
            usedBytes += (endPos - f.size);
            f.size = endPos;
        }
        return static_cast<int>(len);
    }

    int removeByCanonPath(const char *canon) {
        const int idx = findFile(canon);
        if (idx < 0) {
            lastErrno = kVfsErrnoNoEnt;
            return -1;
        }
        FileEntry &f = files[idx];
        if (f.openRefs > 0U) {
            f.unlinked = true;
            secureZero(f.path, sizeof(f.path));
        } else {
            freeFileEntry(f);
        }
        return 0;
    }

    int addDirSingle(const char *canon) {
        if (!canon || canon[0] == '\0') return -1;
        if (isDirPath(canon)) return 0;
        if (findFile(canon) >= 0) {
            lastErrno = kVfsErrnoExist;
            return -1;
        }
        for (size_t i = 0; i < kMaxCustomDirs; ++i) {
            if (!customDirs[i].used) {
                customDirs[i].used = true;
                const size_t n = strlen(canon);
                memcpy(customDirs[i].path, canon, n + 1U);
                return 0;
            }
        }
        lastErrno = kVfsErrnoNoSpc;
        return -1;
    }

    int mkdirRecursive(const char *canon) {
        if (!canon || canon[0] != '/') {
            lastErrno = kVfsErrnoInval;
            return -1;
        }
        if (isDirPath(canon)) return 0;
        char partial[kMaxPathBytes] = {};
        const size_t len = strlen(canon);
        if (len >= sizeof(partial)) {
            lastErrno = kVfsErrnoInval;
            return -1;
        }
        for (size_t i = 1; i <= len; ++i) {
            if (i == len || canon[i] == '/') {
                memcpy(partial, canon, i);
                partial[i] = '\0';
                if (addDirSingle(partial) != 0) return -1;
            }
        }
        return 0;
    }

    int rmdirRecursive(const char *canon) {
        if (!canon || strcmp(canon, "/") == 0) {
            lastErrno = kVfsErrnoPerm;
            return -1;
        }
        if (!isDirPath(canon)) {
            lastErrno = kVfsErrnoNoEnt;
            return -1;
        }
        const size_t clen = strlen(canon);
        for (size_t i = 0; i < kMaxFiles; ++i) {
            if (files[i].used && !files[i].unlinked &&
                strncmp(files[i].path, canon, clen) == 0 && files[i].path[clen] == '/') {
                if (files[i].openRefs > 0U) {
                    files[i].unlinked = true;
                    secureZero(files[i].path, sizeof(files[i].path));
                } else {
                    freeFileEntry(files[i]);
                }
            }
        }
        for (size_t i = 0; i < kMaxCustomDirs; ++i) {
            if (!customDirs[i].used) continue;
            if (strcmp(customDirs[i].path, canon) == 0 ||
                (strncmp(customDirs[i].path, canon, clen) == 0 && customDirs[i].path[clen] == '/')) {
                customDirs[i].used = false;
                customDirs[i].path[0] = '\0';
            }
        }
        return 0;
    }

    int openByCanonPath(const char *canon, uint32_t flags) {
        if (isDirPath(canon)) {
            lastErrno = kVfsErrnoIsDir;
            return -1;
        }
        int fileIdx = findFile(canon);
        if (fileIdx >= 0) {
            if ((flags & (kVfsOCreat | kVfsOExcl)) == (kVfsOCreat | kVfsOExcl)) {
                lastErrno = kVfsErrnoExist;
                return -1;
            }
        } else {
            if ((flags & kVfsOCreat) == 0U) {
                lastErrno = kVfsErrnoNoEnt;
                return -1;
            }
            fileIdx = allocFileSlot(canon);
            if (fileIdx < 0) return -1;
        }
        int fdSlot = -1;
        for (size_t i = 0; i < kMaxOpenFds; ++i) {
            if (!fds[i].used) { fdSlot = static_cast<int>(i); break; }
        }
        if (fdSlot < 0) {
            lastErrno = kVfsErrnoMFile;
            return -1;
        }
        if ((flags & kVfsOTrunc) != 0U) {
            truncateFile(files[fileIdx]);
        }
        fds[fdSlot].used = true;
        fds[fdSlot].fileIdx = fileIdx;
        fds[fdSlot].flags = flags;
        fds[fdSlot].offset = ((flags & kVfsOAppend) != 0U) ? files[fileIdx].size : 0U;
        ++files[fileIdx].openRefs;
        lastErrno = 0;
        return kFdBase + fdSlot;
    }

    int linkByCanonPath(const char *oldCanon, const char *newCanon) {
        const int srcIdx = findFile(oldCanon);
        if (srcIdx < 0) {
            lastErrno = kVfsErrnoNoEnt;
            return -1;
        }
        if (findFile(newCanon) >= 0 || isDirPath(newCanon)) {
            lastErrno = kVfsErrnoExist;
            return -1;
        }
        const int dstIdx = allocFileSlot(newCanon);
        if (dstIdx < 0) return -1;
        if (files[srcIdx].size > 0U && files[srcIdx].data) {
            if (writeFileAt(files[dstIdx], 0U, files[srcIdx].data, files[srcIdx].size) < 0) {
                freeFileEntry(files[dstIdx]);
                return -1;
            }
        }
        return 0;
    }

    int renameByCanonPath(const char *oldCanon, const char *newCanon) {
        const int srcIdx = findFile(oldCanon);
        if (srcIdx < 0) {
            lastErrno = kVfsErrnoNoEnt;
            return -1;
        }
        if (strcmp(oldCanon, newCanon) == 0) return 0;
        if (isDirPath(newCanon)) {
            lastErrno = kVfsErrnoIsDir;
            return -1;
        }
        const int dstIdx = findFile(newCanon);
        if (dstIdx >= 0 && dstIdx != srcIdx) {
            (void)removeByCanonPath(newCanon);
        }
        const size_t n = strlen(newCanon);
        memcpy(files[srcIdx].path, newCanon, n + 1U);
        return 0;
    }

    void fillStatRsp(uint8_t *sb, uint32_t cmdId, bool isDir, uint32_t ino, size_t sz) const {
        memset(sb, 0, 0x68U);
        wrLe32(sb + 0x00, cmdId);
        wrLe64(sb + 0x04, 1ULL);
        wrLe32(sb + 0x14, isDir ? 0040700U : 0100600U);
        wrLe32(sb + 0x18, 1U);
        wrLe64(sb + 0x30, static_cast<uint64_t>(sz));
        wrLe32(sb + 0x38, 4096U);
        wrLe64(sb + 0x3C, static_cast<uint64_t>((sz + 511U) / 512U));
        wrLe64(sb + 0x5C, static_cast<uint64_t>(ino));
        wrLe32(sb + 0x64, 0U);
    }

    OpenFd *lookupFd(int32_t fd) {
        if (fd < kFdBase || fd >= kFdBase + static_cast<int32_t>(kMaxOpenFds)) return nullptr;
        OpenFd &of = fds[fd - kFdBase];
        if (!of.used || of.fileIdx < 0 || of.fileIdx >= static_cast<int32_t>(kMaxFiles)) return nullptr;
        if (!files[of.fileIdx].used) return nullptr;
        return &of;
    }

    // ========================================================================
    // FS Listener 0x0a Handler (matches libdrmfs.so @ 0x5350..0x6550)
    // ========================================================================
    int handleFs(uint8_t *sb, size_t sbCap) {
        if (!sb || sbCap < kFsMinSbBytes) return -22;
        ++fsOps;
        const uint32_t cmdId = rdLe32(sb + 0x00);

        if (cmdId == kFsCmdGetErrno) {
            wrLe32(sb + 0x00, cmdId);
            wrLe32(sb + 0x04, static_cast<uint32_t>(lastErrno));
            return 0;
        }

        if (cmdId == kFsCmdOpen || cmdId == kFsCmdCreat || cmdId == kFsCmdOpenAt) {
            const uint32_t flags = (cmdId == kFsCmdCreat)
                ? (kVfsOWrOnly | kVfsOCreat | kVfsOTrunc)
                : ((cmdId == kFsCmdOpenAt) ? rdLe32(sb + 0x108) : rdLe32(sb + 0x104));
            const char *rawPath = reinterpret_cast<const char *>(sb + ((cmdId == kFsCmdOpenAt) ? 0x08U : 0x04U));
            char canon[kMaxPathBytes] = {};
            if (!canonicalizePath(rawPath, kMaxPathBytes, nullptr, canon, sizeof(canon))) {
                ++errOps;
                lastErrno = kVfsErrnoAcces;
                wrLe32(sb + 0x00, cmdId);
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            const int fd = openByCanonPath(canon, flags);
            wrLe32(sb + 0x00, cmdId);
            if (fd < 0) {
                ++errOps;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            wrLe32(sb + 0x04, static_cast<uint32_t>(fd));
            return 0;
        }

        if (cmdId == kFsCmdRead) {
            const int32_t fd = static_cast<int32_t>(rdLe32(sb + 0x04));
            uint32_t count = rdLe32(sb + 0x08);
            if (count > kFsMaxIoBytes) count = kFsMaxIoBytes;
            OpenFd *of = lookupFd(fd);
            wrLe32(sb + 0x00, cmdId);
            if (!of) {
                ++errOps;
                lastErrno = kVfsErrnoBadf;
                wrLe32(sb + 0x4E24, static_cast<uint32_t>(-1));
                return 0;
            }
            FileEntry &f = files[of->fileIdx];
            uint32_t actual = 0;
            if (of->offset < f.size && f.data) {
                const size_t avail = f.size - of->offset;
                actual = (avail < count) ? static_cast<uint32_t>(avail) : count;
                if (actual > 0U) {
                    memcpy(sb + 0x04, f.data + of->offset, actual);
                    of->offset += actual;
                }
            }
            lastErrno = 0;
            wrLe32(sb + 0x4E24, actual);
            return 0;
        }

        if (cmdId == kFsCmdWrite) {
            const int32_t fd = static_cast<int32_t>(rdLe32(sb + 0x04));
            const uint32_t count = rdLe32(sb + 0x4E28);
            OpenFd *of = lookupFd(fd);
            wrLe32(sb + 0x00, cmdId);
            if (!of || count > kFsMaxIoBytes) {
                ++errOps;
                lastErrno = of ? kVfsErrnoInval : kVfsErrnoBadf;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            FileEntry &f = files[of->fileIdx];
            if ((of->flags & kVfsOAppend) != 0U) of->offset = f.size;
            const int wr = writeFileAt(f, of->offset, sb + 0x08, count);
            if (wr < 0) {
                ++errOps;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            of->offset += static_cast<size_t>(wr);
            lastErrno = 0;
            wrLe32(sb + 0x04, static_cast<uint32_t>(wr));
            return 0;
        }

        if (cmdId == kFsCmdClose) {
            const int32_t fd = static_cast<int32_t>(rdLe32(sb + 0x04));
            OpenFd *of = lookupFd(fd);
            wrLe32(sb + 0x00, cmdId);
            if (!of) {
                ++errOps;
                lastErrno = kVfsErrnoBadf;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            FileEntry &f = files[of->fileIdx];
            if (f.openRefs > 0U) --f.openRefs;
            of->used = false;
            of->fileIdx = -1;
            of->flags = 0;
            of->offset = 0;
            if (f.unlinked && f.openRefs == 0U) {
                freeFileEntry(f);
            }
            lastErrno = 0;
            wrLe32(sb + 0x04, 0U);
            return 0;
        }

        if (cmdId == kFsCmdLseek) {
            const int32_t fd = static_cast<int32_t>(rdLe32(sb + 0x04));
            const int32_t off = static_cast<int32_t>(rdLe32(sb + 0x08));
            const int32_t whence = static_cast<int32_t>(rdLe32(sb + 0x0C));
            OpenFd *of = lookupFd(fd);
            wrLe32(sb + 0x00, cmdId);
            if (!of) {
                ++errOps;
                lastErrno = kVfsErrnoBadf;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            int64_t base = 0;
            if (whence == 0) base = 0;
            else if (whence == 1) base = static_cast<int64_t>(of->offset);
            else if (whence == 2) base = static_cast<int64_t>(files[of->fileIdx].size);
            else {
                ++errOps;
                lastErrno = kVfsErrnoInval;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            const int64_t next = base + static_cast<int64_t>(off);
            if (next < 0 || next > static_cast<int64_t>(kMaxSingleFileBytes)) {
                ++errOps;
                lastErrno = kVfsErrnoInval;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            of->offset = static_cast<size_t>(next);
            lastErrno = 0;
            wrLe32(sb + 0x04, static_cast<uint32_t>(next));
            return 0;
        }

        if (cmdId == kFsCmdFsync || cmdId == kFsCmdFcntl) {
            const int32_t fd = static_cast<int32_t>(rdLe32(sb + 0x04));
            OpenFd *of = lookupFd(fd);
            wrLe32(sb + 0x00, cmdId);
            if (!of) {
                ++errOps;
                lastErrno = kVfsErrnoBadf;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            lastErrno = 0;
            wrLe32(sb + 0x04, 0U);
            return 0;
        }

        if (cmdId == kFsCmdUnlink || cmdId == kFsCmdUnlinkAt) {
            const char *rawPath = reinterpret_cast<const char *>(sb + ((cmdId == kFsCmdUnlinkAt) ? 0x08U : 0x04U));
            char canon[kMaxPathBytes] = {};
            wrLe32(sb + 0x00, cmdId);
            if (!canonicalizePath(rawPath, kMaxPathBytes, nullptr, canon, sizeof(canon))) {
                ++errOps;
                lastErrno = kVfsErrnoAcces;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            if (removeByCanonPath(canon) != 0) {
                ++errOps;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            lastErrno = 0;
            wrLe32(sb + 0x04, 0U);
            return 0;
        }

        if (cmdId == kFsCmdLink) {
            char oldCanon[kMaxPathBytes] = {};
            char newCanon[kMaxPathBytes] = {};
            wrLe32(sb + 0x00, cmdId);
            if (!canonicalizePath(reinterpret_cast<const char *>(sb + 0x04), kMaxPathBytes, nullptr, oldCanon, sizeof(oldCanon)) ||
                !canonicalizePath(reinterpret_cast<const char *>(sb + 0x104), kMaxPathBytes, nullptr, newCanon, sizeof(newCanon))) {
                ++errOps;
                lastErrno = kVfsErrnoAcces;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            if (linkByCanonPath(oldCanon, newCanon) != 0) {
                ++errOps;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            lastErrno = 0;
            wrLe32(sb + 0x04, 0U);
            return 0;
        }

        if (cmdId == kFsCmdRename) {
            char oldCanon[kMaxPathBytes] = {};
            char newCanon[kMaxPathBytes] = {};
            wrLe32(sb + 0x00, cmdId);
            if (!canonicalizePath(reinterpret_cast<const char *>(sb + 0x04), kMaxPathBytes, nullptr, oldCanon, sizeof(oldCanon)) ||
                !canonicalizePath(reinterpret_cast<const char *>(sb + 0x104), kMaxPathBytes, nullptr, newCanon, sizeof(newCanon))) {
                ++errOps;
                lastErrno = kVfsErrnoAcces;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            if (renameByCanonPath(oldCanon, newCanon) != 0) {
                ++errOps;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            lastErrno = 0;
            wrLe32(sb + 0x04, 0U);
            return 0;
        }

        if (cmdId == kFsCmdFstat) {
            const int32_t fd = static_cast<int32_t>(rdLe32(sb + 0x04));
            OpenFd *of = lookupFd(fd);
            if (!of) {
                ++errOps;
                lastErrno = kVfsErrnoBadf;
                memset(sb, 0, 0x68U);
                wrLe32(sb + 0x00, cmdId);
                wrLe32(sb + 0x64, static_cast<uint32_t>(-1));
                return 0;
            }
            lastErrno = 0;
            fillStatRsp(sb, cmdId, false, files[of->fileIdx].ino, files[of->fileIdx].size);
            return 0;
        }

        if (cmdId == kFsCmdLstat) {
            char canon[kMaxPathBytes] = {};
            if (!canonicalizePath(reinterpret_cast<const char *>(sb + 0x04), kMaxPathBytes, nullptr, canon, sizeof(canon))) {
                ++errOps;
                lastErrno = kVfsErrnoAcces;
                memset(sb, 0, 0x68U);
                wrLe32(sb + 0x00, cmdId);
                wrLe32(sb + 0x64, static_cast<uint32_t>(-1));
                return 0;
            }
            const int idx = findFile(canon);
            if (idx >= 0) {
                lastErrno = 0;
                fillStatRsp(sb, cmdId, false, files[idx].ino, files[idx].size);
                return 0;
            }
            if (isDirPath(canon)) {
                lastErrno = 0;
                fillStatRsp(sb, cmdId, true, 1U, 0U);
                return 0;
            }
            ++errOps;
            lastErrno = kVfsErrnoNoEnt;
            memset(sb, 0, 0x68U);
            wrLe32(sb + 0x00, cmdId);
            wrLe32(sb + 0x64, static_cast<uint32_t>(-1));
            return 0;
        }

        if (cmdId == kFsCmdMkdir) {
            char canon[kMaxPathBytes] = {};
            wrLe32(sb + 0x00, cmdId);
            if (!canonicalizePath(reinterpret_cast<const char *>(sb + 0x04), kMaxPathBytes, nullptr, canon, sizeof(canon))) {
                ++errOps;
                lastErrno = kVfsErrnoAcces;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            // Matches libdrmfs.so @ 0x6ed0..0x703c: mkdir -p, returns 0 if already exists!
            if (mkdirRecursive(canon) != 0) {
                ++errOps;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            lastErrno = 0;
            wrLe32(sb + 0x04, 0U);
            return 0;
        }

        if (cmdId == kFsCmdRmdir) {
            char canon[kMaxPathBytes] = {};
            wrLe32(sb + 0x00, cmdId);
            if (!canonicalizePath(reinterpret_cast<const char *>(sb + 0x04), kMaxPathBytes, nullptr, canon, sizeof(canon))) {
                ++errOps;
                lastErrno = kVfsErrnoAcces;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            // Matches libdrmfs.so 0x20D -> rmdir_h (recursive)
            if (rmdirRecursive(canon) != 0) {
                ++errOps;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            lastErrno = 0;
            wrLe32(sb + 0x04, 0U);
            return 0;
        }

        if (cmdId == kFsCmdRemove) {
            char canon[kMaxPathBytes] = {};
            wrLe32(sb + 0x00, cmdId);
            if (!canonicalizePath(reinterpret_cast<const char *>(sb + 0x04), kMaxPathBytes, nullptr, canon, sizeof(canon))) {
                ++errOps;
                lastErrno = kVfsErrnoAcces;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            // Matches libdrmfs.so 0x213 -> file_remove (unlink file OR recursive rmdir_h)
            int rrc = (findFile(canon) >= 0) ? removeByCanonPath(canon) : rmdirRecursive(canon);
            if (rrc != 0) {
                ++errOps;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            lastErrno = 0;
            wrLe32(sb + 0x04, 0U);
            return 0;
        }

        if (cmdId == kFsCmdChownMod) {
            lastErrno = 0;
            wrLe32(sb + 0x00, cmdId);
            wrLe32(sb + 0x04, 0U);
            return 0;
        }

        if (cmdId == kFsCmdTelldir) {
            ++errOps;
            lastErrno = kVfsErrnoNoSys;
            wrLe32(sb + 0x00, cmdId);
            wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
            return 0;
        }

        if (cmdId == kFsCmdTestDir) {
            char canon[kMaxPathBytes] = {};
            wrLe32(sb + 0x00, cmdId);
            if (!canonicalizePath(reinterpret_cast<const char *>(sb + 0x04), kMaxPathBytes, nullptr, canon, sizeof(canon))) {
                ++errOps;
                lastErrno = kVfsErrnoAcces;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
                return 0;
            }
            if (isDirPath(canon)) {
                lastErrno = 0;
                wrLe32(sb + 0x04, 0U);
            } else {
                ++errOps;
                lastErrno = kVfsErrnoNoEnt;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
            }
            return 0;
        }

        if (cmdId == kFsCmdGetPartitionFreeSize) {
            // Matches libdrmfs.so 0x218 @ 0x57a0..0x6680:
            //   req: { uint32_t cmdId=0x218; char path[256]; }
            //   rsp (16 B packed): { uint32_t cmdId=0x218; uint64_t free_bytes; int32_t ret; }
            ++statFsOps;
            char canon[kMaxPathBytes] = {};
            const bool pathOk = canonicalizePath(reinterpret_cast<const char *>(sb + 0x04), kMaxPathBytes,
                                                 nullptr, canon, sizeof(canon));
            memset(sb, 0, 0x10U);
            wrLe32(sb + 0x00, cmdId);
            if (!pathOk) {
                ++errOps;
                lastErrno = kVfsErrnoAcces;
                wrLe64(sb + 0x04, 0ULL);
                wrLe32(sb + 0x0C, static_cast<uint32_t>(-1));
                return 0;
            }
            const uint64_t availBytes = (quotaBytes > allocBytes) ? static_cast<uint64_t>(quotaBytes - allocBytes) : 0ULL;
            lastErrno = 0;
            wrLe64(sb + 0x04, availBytes);
            wrLe32(sb + 0x0C, 0U);
            return 0;
        }

        if (cmdId == kFsCmdOpenDir) {
            // Matches libdrmfs.so 0x219 @ 0x5a44..0x66bc:
            //   rsp (16 B packed): { uint32_t cmdId=0x219; uint64_t dirptr; int32_t ret; }
            char canon[kMaxPathBytes] = {};
            const bool ok = canonicalizePath(reinterpret_cast<const char *>(sb + 0x04), kMaxPathBytes,
                                             nullptr, canon, sizeof(canon)) && isDirPath(canon);
            memset(sb, 0, 0x10U);
            wrLe32(sb + 0x00, cmdId);
            if (!ok) {
                ++errOps;
                lastErrno = kVfsErrnoNoEnt;
                wrLe64(sb + 0x04, 0ULL);
                wrLe32(sb + 0x0C, static_cast<uint32_t>(-3));
                return 0;
            }
            for (size_t i = 0; i < kMaxOpenDirs; ++i) {
                if (!openDirs[i].used) {
                    openDirs[i].used = true;
                    openDirs[i].cursor = 0U;
                    const size_t n = strlen(canon);
                    memcpy(openDirs[i].path, canon, n + 1U);
                    lastErrno = 0;
                    wrLe64(sb + 0x04, static_cast<uint64_t>(kDirBase + static_cast<int32_t>(i)));
                    wrLe32(sb + 0x0C, 0U);
                    return 0;
                }
            }
            ++errOps;
            lastErrno = kVfsErrnoMFile;
            wrLe64(sb + 0x04, 0ULL);
            wrLe32(sb + 0x0C, static_cast<uint32_t>(-3));
            return 0;
        }

        if (cmdId == kFsCmdReadDir) {
            // Matches libdrmfs.so 0x21A @ 0x5868..0x6560:
            //   req: { uint32_t cmdId=0x21A; uint64_t dirptr; }
            //   rsp (0x11B B): +0x00 cmdId, +0x04 d_ino(8), +0x0C d_off(8), +0x14 d_reclen(2),
            //                  +0x16 d_type(1), +0x17 d_name(256), +0x117 ret(4)
            const uint64_t dh64 = rdLe64(sb + 0x04);
            memset(sb, 0, 0x120U);
            wrLe32(sb + 0x00, cmdId);
            if (dh64 < static_cast<uint64_t>(kDirBase) ||
                dh64 >= static_cast<uint64_t>(kDirBase + static_cast<int32_t>(kMaxOpenDirs)) ||
                !openDirs[dh64 - static_cast<uint64_t>(kDirBase)].used) {
                ++errOps;
                lastErrno = kVfsErrnoBadf;
                wrLe32(sb + 0x117, static_cast<uint32_t>(-2));
                return 0;
            }
            OpenDir &od = openDirs[dh64 - static_cast<uint64_t>(kDirBase)];
            const size_t dlen = strlen(od.path);
            const bool isRoot = (dlen == 1U && od.path[0] == '/');
            while (od.cursor < kMaxFiles) {
                const uint32_t idx = od.cursor++;
                if (!files[idx].used || files[idx].unlinked) continue;
                const char *fp = files[idx].path;
                const char *child = nullptr;
                if (isRoot) {
                    if (fp[0] == '/' && fp[1] != '\0') child = fp + 1;
                } else if (strncmp(fp, od.path, dlen) == 0 && fp[dlen] == '/') {
                    child = fp + dlen + 1U;
                }
                if (!child || strchr(child, '/') != nullptr) continue;
                const size_t clen = strlen(child);
                if (clen >= 255U) continue;
                wrLe64(sb + 0x04, files[idx].ino);
                wrLe64(sb + 0x0C, od.cursor);
                wrLe16(sb + 0x14, static_cast<uint16_t>(0x13U + clen + 1U));
                sb[0x16] = 8U; // DT_REG
                memcpy(sb + 0x17, child, clen + 1U);
                wrLe32(sb + 0x117, 0U);
                lastErrno = 0;
                return 0;
            }
            wrLe32(sb + 0x117, 0U);
            lastErrno = 0;
            return 0;
        }

        if (cmdId == kFsCmdCloseDir) {
            const uint64_t dh64 = rdLe64(sb + 0x04);
            wrLe32(sb + 0x00, cmdId);
            if (dh64 < static_cast<uint64_t>(kDirBase) ||
                dh64 >= static_cast<uint64_t>(kDirBase + static_cast<int32_t>(kMaxOpenDirs)) ||
                !openDirs[dh64 - static_cast<uint64_t>(kDirBase)].used) {
                ++errOps;
                lastErrno = kVfsErrnoBadf;
                wrLe32(sb + 0x04, static_cast<uint32_t>(-2));
                return 0;
            }
            const size_t slot = static_cast<size_t>(dh64 - static_cast<uint64_t>(kDirBase));
            openDirs[slot].used = false;
            openDirs[slot].cursor = 0U;
            openDirs[slot].path[0] = '\0';
            lastErrno = 0;
            wrLe32(sb + 0x04, 0U);
            return 0;
        }

        ++errOps;
        ++unkFsCmdCnt;
        lastUnkFsCmd = cmdId;
        lastErrno = kVfsErrnoNoSys;
        wrLe32(sb + 0x00, cmdId);
        wrLe32(sb + 0x04, static_cast<uint32_t>(-1));
        return 0;
    }

    // ========================================================================
    // GPFS Listener 0x7000 Handler (matches libdrmfs.so @ 0x79b4..0x8924)
    // ========================================================================
    static inline const char *gpfsPrefixForCmd(uint32_t cmdId) {
        if (cmdId >= 4U && cmdId <= 7U) return "/data/vendor/tzstorage/";
        if (cmdId >= 8U && cmdId <= 11U) return "/mnt/vendor/persist/data/";
        return nullptr;
    }

    int handleGpfs(uint8_t *sb, size_t sbCap) {
        if (!sb || sbCap < kGpfsMinSbBytes) return -22;
        ++gpfsOps;
        const uint32_t cmdId = rdLe32(sb + 0x00);
        if (cmdId == kGpfsCmdVersion) {
            lastErrno = 0;
            wrLe32(sb + 0x00, cmdId);
            wrLe32(sb + 0x04, 2U);
            wrLe32(sb + 0x08, 0U);
            return 0;
        }
        if (cmdId > 11U) {
            ++errOps;
            ++unkGpfsCmdCnt;
            lastUnkGpfsCmd = cmdId;
            lastErrno = kVfsErrnoInval;
            wrLe32(sb + 0x00, cmdId);
            wrLe32(sb + 0x04, static_cast<uint32_t>(kVfsErrnoInval));
            return 0;
        }

        const char *prefix = gpfsPrefixForCmd(cmdId);
        const uint32_t op = cmdId & 3U; // 0=read, 1=write, 2=remove, 3=rename

        if (op == 0U) {
            const int32_t offset = static_cast<int32_t>(rdLe32(sb + 0x104));
            uint32_t reqLen = rdLe32(sb + 0x108);
            char canon[kMaxPathBytes] = {};
            if (!canonicalizePath(reinterpret_cast<const char *>(sb + 0x04), kMaxPathBytes, prefix, canon, sizeof(canon))) {
                ++errOps;
                lastErrno = kVfsErrnoAcces;
                wrLe32(sb + 0x00, cmdId);
                wrLe32(sb + 0x04, static_cast<uint32_t>(kVfsErrnoAcces));
                wrLe32(sb + 0x08, 0U);
                return 0;
            }
            if (offset < 0) {
                ++errOps;
                lastErrno = kVfsErrnoInval;
                wrLe32(sb + 0x00, cmdId);
                wrLe32(sb + 0x04, static_cast<uint32_t>(kVfsErrnoInval));
                wrLe32(sb + 0x08, 0U);
                return 0;
            }
            const int idx = findFile(canon);
            if (idx < 0) {
                ++errOps;
                lastErrno = kVfsErrnoNoEnt;
                wrLe32(sb + 0x00, cmdId);
                wrLe32(sb + 0x04, static_cast<uint32_t>(kVfsErrnoNoEnt));
                wrLe32(sb + 0x08, 0U);
                return 0;
            }
            if (reqLen > kGpfsMaxIoBytes) reqLen = kGpfsMaxIoBytes;
            if (reqLen > sbCap - 0x0CU) reqLen = static_cast<uint32_t>(sbCap - 0x0CU);
            FileEntry &f = files[idx];
            uint32_t actual = 0;
            const size_t uoff = static_cast<size_t>(offset);
            if (uoff < f.size && f.data) {
                const size_t avail = f.size - uoff;
                actual = (avail < reqLen) ? static_cast<uint32_t>(avail) : reqLen;
                if (actual > 0U) {
                    memcpy(sb + 0x0C, f.data + uoff, actual);
                }
            }
            lastErrno = 0;
            wrLe32(sb + 0x00, cmdId);
            wrLe32(sb + 0x04, 0U);
            wrLe32(sb + 0x08, actual);
            return 0;
        }

        if (op == 1U) {
            const int32_t offset = static_cast<int32_t>(rdLe32(sb + 0x104));
            const uint32_t reqLen = rdLe32(sb + 0x108);
            char canon[kMaxPathBytes] = {};
            if (!canonicalizePath(reinterpret_cast<const char *>(sb + 0x04), kMaxPathBytes, prefix, canon, sizeof(canon))) {
                ++errOps;
                lastErrno = kVfsErrnoAcces;
                wrLe32(sb + 0x00, cmdId);
                wrLe32(sb + 0x04, static_cast<uint32_t>(kVfsErrnoAcces));
                wrLe32(sb + 0x08, 0U);
                return 0;
            }
            if (offset < 0 || reqLen > kGpfsMaxIoBytes || size_t(reqLen) > sbCap - 0x110U) {
                ++errOps;
                lastErrno = kVfsErrnoInval;
                wrLe32(sb + 0x00, cmdId);
                wrLe32(sb + 0x04, static_cast<uint32_t>(kVfsErrnoInval));
                wrLe32(sb + 0x08, 0U);
                return 0;
            }
            int idx = findFile(canon);
            if (idx < 0) {
                idx = allocFileSlot(canon);
                if (idx < 0) {
                    ++errOps;
                    wrLe32(sb + 0x00, cmdId);
                    wrLe32(sb + 0x04, static_cast<uint32_t>(lastErrno ? lastErrno : kVfsErrnoNoSpc));
                    wrLe32(sb + 0x08, 0U);
                    return 0;
                }
            }
            const int wr = writeFileAt(files[idx], static_cast<size_t>(offset), sb + 0x110, reqLen);
            if (wr < 0) {
                ++errOps;
                wrLe32(sb + 0x00, cmdId);
                wrLe32(sb + 0x04, static_cast<uint32_t>(lastErrno ? lastErrno : kVfsErrnoNoSpc));
                wrLe32(sb + 0x08, 0U);
                return 0;
            }
            lastErrno = 0;
            wrLe32(sb + 0x00, cmdId);
            wrLe32(sb + 0x04, 0U);
            wrLe32(sb + 0x08, static_cast<uint32_t>(wr));
            return 0;
        }

        if (op == 2U) {
            char canon[kMaxPathBytes] = {};
            if (!canonicalizePath(reinterpret_cast<const char *>(sb + 0x04), kMaxPathBytes, prefix, canon, sizeof(canon))) {
                ++errOps;
                lastErrno = kVfsErrnoAcces;
                wrLe32(sb + 0x00, cmdId);
                wrLe32(sb + 0x04, static_cast<uint32_t>(kVfsErrnoAcces));
                return 0;
            }
            if (removeByCanonPath(canon) != 0) {
                ++errOps;
                wrLe32(sb + 0x00, cmdId);
                wrLe32(sb + 0x04, static_cast<uint32_t>(lastErrno ? lastErrno : kVfsErrnoNoEnt));
                return 0;
            }
            lastErrno = 0;
            wrLe32(sb + 0x00, cmdId);
            wrLe32(sb + 0x04, 0U);
            return 0;
        }

        char oldCanon[kMaxPathBytes] = {};
        char newCanon[kMaxPathBytes] = {};
        if (!canonicalizePath(reinterpret_cast<const char *>(sb + 0x04), kMaxPathBytes, prefix, oldCanon, sizeof(oldCanon)) ||
            !canonicalizePath(reinterpret_cast<const char *>(sb + 0x104), kMaxPathBytes, prefix, newCanon, sizeof(newCanon))) {
            ++errOps;
            lastErrno = kVfsErrnoAcces;
            wrLe32(sb + 0x00, cmdId);
            wrLe32(sb + 0x04, static_cast<uint32_t>(kVfsErrnoAcces));
            return 0;
        }
        if (renameByCanonPath(oldCanon, newCanon) != 0) {
            ++errOps;
            wrLe32(sb + 0x00, cmdId);
            wrLe32(sb + 0x04, static_cast<uint32_t>(lastErrno ? lastErrno : kVfsErrnoNoEnt));
            return 0;
        }
        lastErrno = 0;
        wrLe32(sb + 0x00, cmdId);
        wrLe32(sb + 0x04, 0U);
        return 0;
    }
};

} // namespace pdxfp
