// Validate an entire selected set before any in-memory tag edits.
// Select the C49 phone manifest explicitly for its alternate release.
#ifdef PDX_BT_HOST
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <openssl/sha.h>
#define EAUTH EACCES
#else
#include <sys/param.h>
#include <sys/errno.h>
#include <sys/systm.h>
#include <libkern/crypto/sha2.h>
#endif
struct SonyFirmwareFile {
    const char *name;
    size_t bytes;
    uint8_t sha256[SHA256_DIGEST_LENGTH];
};
#if PDX_BT_C49_FILES
#include "SonyFirmware.generated.h"
#else
#include "Vendor20.h"
#endif
int sony069_bt_verify_firmware(const char *,const uint8_t *,size_t);
int sony069_bt_verify_firmware(const char *name,const uint8_t *p,size_t n)
{
    if(!name||!p||!n) return EINVAL;
    for(size_t i=0;i<sizeof(bt_files)/sizeof(bt_files[0]);i++){
        if(strcmp(name,bt_files[i].name)) continue;
        if(n!=bt_files[i].bytes) return EINVAL;
        SHA256_CTX ctx;
        uint8_t digest[SHA256_DIGEST_LENGTH];
        SHA256_Init(&ctx);
        SHA256_Update(&ctx,p,n);
        SHA256_Final(digest,&ctx);
        return memcmp(digest,bt_files[i].sha256,sizeof digest)?EAUTH:0;
    }
    return EAUTH;
}
