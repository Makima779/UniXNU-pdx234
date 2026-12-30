/* 24A446: use the Preboot view on the Data disk only. No path or identity override.
 * With persistence the files of an earlier boot are there: the writer compares and leaves equal ones alone (-1). */
extern const uint8_t pdx_mav22_boot_z[];
extern volatile int native_owner_boot_manifest_status;
extern uint8_t native_owner_boot_manifest_hash[48];
unsigned pdx_fw70_count;
int pdx_fw70_error = -1;

static int
pdx_preboot70(proc_t p, user_addr_t scratch)
{
    if (native_owner_boot_manifest_status)
        return ENOTSUP;
    static const struct { const char *name; uint32_t offset, packed, size; } files[] = {
@ROWS@
    };
    static const char hex[] = "0123456789ABCDEF";
    char key[97], path[192];
    for (unsigned i = 0; i < 48; ++i) {
        unsigned byte = native_owner_boot_manifest_hash[i];
        key[i*2] = hex[byte >> 4];
        key[i*2+1] = hex[byte & 15];
    }
    key[96] = 0;
    vfs_context_t ctx = vfs_context_current();
    for (unsigned i = 0; i < sizeof(files)/sizeof(files[0]); ++i) {
        int len = snprintf(path, sizeof(path), "/private/var/ngpu/preboot/%s/usr/local/standalone/firmware/Baseband/Mav22/%s", key, files[i].name);
        if (len < 0 || (size_t)len >= sizeof(path)) return ENAMETOOLONG;
        int err = native_stage3_write_zblob(p, scratch, path, pdx_mav22_boot_z + files[i].offset,
                                        files[i].packed, files[i].size, 0444, ctx);
        if (err && err != -1) return err;
        ++pdx_fw70_count;
    }
    return 0;
}
