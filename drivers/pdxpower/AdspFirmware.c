// SPDX-License-Identifier: BSD-2-Clause-Patent
// Firmware files for the remote processors (they are never part of the build), from one of two places:
// - "modem:NAME": the device's own split image NAME.b00, NAME.b01, ... in /image of its firmware partition (modem_a, else modem_b), a
//   FAT volume read in place through the UFS driver (read only; nothing is installed and the boot image does not grow);
// - any other path: a file on a mounted volume (such as adsp.mbn installed by the owner below /private/var/firmware), read through VFS.
// Plain reads on the caller's thread: the ADSP thread is the only caller and it runs no interrupt work, so a slow read only delays that
// bring-up.
#include <IOKit/IOLib.h>
#include <sys/errno.h>
#include <string.h>
#include "FatVolume.h"
#include "QcomMdt.h"

int sheng_fw_open(const char *path, void **handle, uint64_t *size);
int sheng_fw_read(void *handle, uint64_t offset, void *to, size_t length);
void sheng_fw_close(void *handle);

extern int native_ufs_part_find(const char *name, uint32_t *lun, uint64_t *first, uint64_t *blocks) __attribute__((weak_import));
extern int native_ufs_part_read(uint32_t lun, uint64_t lba, uint32_t blocks, void *dst) __attribute__((weak_import));

// ---- the firmware partition ----
struct partition {
    uint32_t lun;
    uint64_t first;
    uint64_t cached;  // block in block (UINT64_MAX: none)
    uint8_t block[4096];
};
static struct partition *gPart;
static FatVolume *gVolume;
static int gFwSlot = -1;  // NM-R72: -1 modem_a then modem_b, 0 only modem_a, 1 only modem_b
static const char *gFwName = "";

// Bytes of the partition: whole blocks straight into to, the ends of a range through the one-block cache.
static int partitionRead(void *context, uint64_t offset, void *to, size_t length)
{
    struct partition *p = context;
    uint8_t *out = to;
    while (length) {
        const uint64_t lba = offset / 4096;
        const size_t within = (size_t)(offset % 4096);
        if (!within && length >= 4096) {
            const uint32_t n = length / 4096 > 256 ? 256 : (uint32_t)(length / 4096);
            if (!native_ufs_part_read(p->lun, p->first + lba, n, out)) return EIO;
            out += (size_t)n * 4096; offset += (uint64_t)n * 4096; length -= (size_t)n * 4096;
            continue;
        }
        if (p->cached != lba) {
            p->cached = UINT64_MAX;
            if (!native_ufs_part_read(p->lun, p->first + lba, 1, p->block)) return EIO;
            p->cached = lba;
        }
        const size_t take = 4096 - within < length ? 4096 - within : length;
        memcpy(out, p->block + within, take);
        out += take; offset += take; length -= take;
    }
    return 0;
}

static int mountPartition(void)
{
    static const char *const names[] = {"modem_a", "modem_b"};
    if (gVolume) return 0;
    if (!native_ufs_part_find || !native_ufs_part_read) return ENXIO;
    struct partition *p = IOMallocType(struct partition);
    FatVolume *v = IOMallocType(FatVolume);
    int rc = ENOENT;
    for (unsigned i = gFwSlot == 1 ? 1 : 0; i < (gFwSlot == 0 ? 1u : 2u) && rc; ++i) {
        gFwName = names[i];
        uint64_t blocks = 0;
        // ENXIO while the UFS driver is not ready yet: the caller tries again later
        if (!native_ufs_part_find(names[i], &p->lun, &p->first, &blocks)) {rc = ENXIO; continue;}
        p->cached = UINT64_MAX;
        rc = fat_mount(v, blocks * 4096, partitionRead, p) ? EFTYPE : 0;
    }
    if (rc) {IOFreeType(p, struct partition); IOFreeType(v, FatVolume); return rc;}
    gPart = p;
    gVolume = v;
    return 0;
}

struct modem_image {
    QcomMdtSplit split;
    FatFile piece[QCOM_MDT_MAX_SEGMENTS];
};

static int pieceRead(void *context, unsigned piece, uint64_t offset, void *to, size_t length)
{
    struct modem_image *m = context;
    return fat_read(gVolume, &m->piece[piece], offset, to, length);
}

static int openModem(const char *name, struct modem_image **image, uint64_t *size)
{
    char path[48];
    int rc = mountPartition();
    if (rc) return rc;
    struct modem_image *m = IOMallocType(struct modem_image);
    snprintf(path, sizeof path, "image/%s.b00", name);
    FatFile headers;
    rc = fat_open(gVolume, path, &headers);
    if (rc == FatNotFound) rc = ENOENT;
    else if (rc) rc = EIO;
    else if (headers.size < 52 || headers.size > 64 * 1024) rc = EFTYPE;
    uint8_t *bytes = rc ? NULL : IOMallocData(headers.size);
    if (!rc && fat_read(gVolume, &headers, 0, bytes, headers.size)) rc = EIO;
    if (!rc && qcom_mdt_split(&m->split, bytes, headers.size)) rc = EFTYPE;
    if (bytes) IOFreeData(bytes, headers.size);
    for (unsigned i = 0; !rc && i < m->split.count; ++i) {
        if (!m->split.piece[i].size) continue;
        snprintf(path, sizeof path, "image/%s.b%02u", name, i);
        if (fat_open(gVolume, path, &m->piece[i])) rc = ENOENT;
        else if (m->piece[i].size < m->split.piece[i].size) rc = EFTYPE;
    }
    if (rc) {IOFreeType(m, struct modem_image); return rc;}
    *image = m;
    *size = m->split.size;
    return 0;
}

// PDX234: only the device's own firmware partition (no VFS files).
int sheng_fw_open(const char *path, void **handle, uint64_t *size)
{
    struct modem_image *img = NULL;
    if (strncmp(path, "modem:", 6)) return ENOENT;
    const int error = openModem(path + 6, &img, size);
    if (!error) *handle = img;
    return error;
}
int sheng_fw_read(void *handle, uint64_t offset, void *to, size_t length)
{
    struct modem_image *img = handle;
    return qcom_mdt_split_read(&img->split, pieceRead, img, offset, to, length) ? EIO : 0;
}
void sheng_fw_close(void *handle)
{
    struct modem_image *img = handle;
    if (img) IOFreeType(img, struct modem_image);
}

// NM-R72: read-only export of the modem's EFS and calibration partitions for a backup (USB "MODEM part <name> <offset>"). Only these
// five names; offset in 4 KiB units of bytes, at most 256 KiB a call.
int pdx_modem_part(const char *name, uint64_t offset, void *to, uint32_t capacity, uint32_t *done, uint64_t *size)
{
    static const char *const allowed[] = {"modemst1", "modemst2", "fsg", "fsc", "persist"};
    int ok = 0;
    for (unsigned i = 0; i < sizeof allowed / sizeof allowed[0]; ++i) if (!strcmp(name, allowed[i])) ok = 1;
    *done = 0; *size = 0;
    if (!ok) return EPERM;
    if (!native_ufs_part_find || !native_ufs_part_read) return ENXIO;
    uint32_t lun = 0;
    uint64_t first = 0, blocks = 0;
    if (!native_ufs_part_find(name, &lun, &first, &blocks)) return ENOENT;
    *size = blocks * 4096;
    if (offset & 4095) return EINVAL;
    const uint64_t lba = offset / 4096;
    if (lba >= blocks) return 0;
    uint32_t count = capacity / 4096;
    if (count > 64) count = 64;
    if (count > blocks - lba) count = (uint32_t)(blocks - lba);
    void *bounce = IOMallocData((vm_size_t)count * 4096);
    if (!bounce) return ENOMEM;
    int rc = native_ufs_part_read(lun, first + lba, count, bounce) ? 0 : EIO;
    if (!rc) {memcpy(to, bounce, (size_t)count * 4096); *done = count * 4096;}
    IOFreeData(bounce, (vm_size_t)count * 4096);
    return rc;
}

// NM-R72 c6: one EFS partition (same five names) read whole into kernel memory, for the rmtfs RAM shadow. Read only: nothing is ever
// written back to UFS. At most 8 MiB; the caller keeps the buffer for the rest of the boot.
int pdx_efs_load(const char *name, uint8_t **data, uint64_t *size)
{
    *data = NULL; *size = 0;
    uint32_t done = 0;
    uint64_t total = 0;
    uint8_t probe[1];
    int rc = pdx_modem_part(name, 1ull << 40, probe, 0, &done, &total);  // name check and size only (offset past the end)
    if (rc) return rc;
    if (!total || total > (8ull << 20)) return EFBIG;
    uint8_t *buf = IOMallocData((vm_size_t)total);
    if (!buf) return ENOMEM;
    for (uint64_t at = 0; at < total && !rc; at += done) {
        rc = pdx_modem_part(name, at, buf + at, 256 * 1024, &done, &total);
        if (!rc && !done) rc = EIO;
    }
    if (rc) {IOFreeData(buf, (vm_size_t)total); return rc;}
    *data = buf; *size = total;
    return 0;
}

// NM-R72 c3: which firmware partition later opens use (the mounted one is dropped; no image may be open).
void sheng_fw_select(int slot)
{
    if (gVolume) {IOFreeType(gPart, struct partition); IOFreeType(gVolume, FatVolume); gPart = NULL; gVolume = NULL;}
    gFwSlot = slot;
}
// Size, CRC-32 and the first bytes (printable) of one file on modem_a (slot 0) or modem_b (1). Read only.
int pdx_modem_cat(int slot, const char *path, char *out, unsigned size)
{
    sheng_fw_select(slot);
    int rc = mountPartition();
    if (rc) return snprintf(out, size, "cat mount rc=%d\n", rc);
    FatFile file;
    rc = fat_open(gVolume, path, &file);
    if (rc) return snprintf(out, size, "cat %s:%s rc=%d\n", gFwName, path, rc);
    uint8_t *chunk = IOMallocData(65536);
    if (!chunk) return snprintf(out, size, "cat nomem\n");
    uint32_t crc = 0xffffffffu;
    int n = snprintf(out, size, "cat %s:%s size=%llu ", gFwName, path, (unsigned long long)file.size);
    unsigned shown = 0;
    for (uint64_t at = 0; at < file.size && !rc;) {
        const size_t take = file.size - at < 65536 ? (size_t)(file.size - at) : 65536;
        if (fat_read(gVolume, &file, at, chunk, take)) {rc = EIO; break;}
        for (size_t i = 0; i < take; ++i) {
            crc ^= chunk[i];
            for (int k = 0; k < 8; ++k) crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
        }
        if (!at) {
            n += snprintf(out + n, size - n, "crc=PENDING\n");
            for (size_t i = 0; i < take && shown < 1400 && (unsigned)n + 2 < size; ++i, ++shown) {
                const char c = (char)chunk[i];
                out[n++] = (c == '\n' || (c >= 32 && c < 127)) ? c : '.';
            }
            out[n] = 0;
        }
        at += take;
    }
    IOFreeData(chunk, 65536);
    char tail[48];
    snprintf(tail, sizeof tail, "\ncrc32=%08x rc=%d\n", crc ^ 0xffffffffu, rc);
    if ((unsigned)n < size) n += snprintf(out + n, size - n, "%s", tail);
    return n;
}

// NM-R72 c8: one file of the mounted firmware partition for the modem's tftp reads of /readonly/firmware/<path> (Linux tqftpserv: the
// firmware mount): opened once per transfer, read by block, never written. The ADSP/modem thread is the only caller.
void *pdx_modem_fopen(const char *path, uint64_t *size)
{
    if (mountPartition()) return NULL;
    FatFile *file = IOMallocType(FatFile);
    if (!file) return NULL;
    if (fat_open(gVolume, path, file)) {IOFreeType(file, FatFile); return NULL;}
    *size = file->size;
    return file;
}
int pdx_modem_fread(void *file, uint64_t offset, void *to, uint32_t length)
{
    return gVolume && file ? fat_read(gVolume, (const FatFile *)file, offset, to, length) : ENXIO;
}
void pdx_modem_fclose(void *file)
{
    FatFile *f = file;
    if (f) IOFreeType(f, FatFile);
}
