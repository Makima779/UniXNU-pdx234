/*
 * unixnu_bb_cxx.cpp:
 * Dedicated arm64e C++ x8-sret DYLD_INTERPOSE wrappers for
 * /usr/lib/CarrierBundleUtilities.dylib (compiled with -fno-exceptions -fno-rtti -> 0 libc++ deps).
 */
#include <CoreFoundation/CoreFoundation.h>
#include <stdint.h>

extern "C" {
CFTypeRef unixnu_bb_patch_ims_config_plist(CFTypeRef plist, const char *src);
void unixnu_bb_verify_enter(void);
void unixnu_bb_verify_leave(void);
}

struct ub_verify_scope {
    ub_verify_scope() noexcept { unixnu_bb_verify_enter(); }
    ~ub_verify_scope() noexcept { unixnu_bb_verify_leave(); }
    ub_verify_scope(const ub_verify_scope &) = delete;
    ub_verify_scope &operator=(const ub_verify_scope &) = delete;
};

struct ub_cf_shared_dict {
    CFDictionaryRef p;

    ub_cf_shared_dict() noexcept : p(nullptr) {}
    explicit ub_cf_shared_dict(CFDictionaryRef r) noexcept : p(r) {}
    ub_cf_shared_dict(ub_cf_shared_dict &&other) noexcept : p(other.p) { other.p = nullptr; }
    ~ub_cf_shared_dict() noexcept {
        if (p != nullptr) {
            CFRelease(p);
            p = nullptr;
        }
    }
    ub_cf_shared_dict(const ub_cf_shared_dict &) = delete;
    ub_cf_shared_dict &operator=(const ub_cf_shared_dict &) = delete;
};

static_assert(sizeof(ub_cf_shared_dict) == sizeof(void *), "single CFDictionaryRef slot");

extern ub_cf_shared_dict orig_dictAfterMergingPlistsAtPath(const void *path, const void *files)
    __asm__("__Z28dictAfterMergingPlistsAtPathRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEERKNS_6vectorIS5_NS3_IS5_EEEE");

extern bool orig_VerifyCarrierBundleSignature(const void *path, uint64_t sig_type, uint64_t key_type)
    __asm__("__Z28VerifyCarrierBundleSignatureRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE15CBSignatureType16SignatureKeyType");

extern bool orig_VerifyCarrierBundleSignatureForType(const void *path, uint64_t sig_type)
    __asm__("__Z35VerifyCarrierBundleSignatureForTypeRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE15CBSignatureType");

static ub_cf_shared_dict
ub_dictAfterMergingPlistsAtPath(const void *path, const void *files)
{
    ub_cf_shared_dict res = orig_dictAfterMergingPlistsAtPath(path, files);
    if (res.p != nullptr) {
        res.p = (CFDictionaryRef)unixnu_bb_patch_ims_config_plist(res.p, "dictAfterMergingPlistsAtPath");
    }
    return res;
}

static bool
ub_VerifyCarrierBundleSignature(const void *path, uint64_t sig_type, uint64_t key_type)
{
    ub_verify_scope guard;
    return orig_VerifyCarrierBundleSignature(path, sig_type, key_type);
}

static bool
ub_VerifyCarrierBundleSignatureForType(const void *path, uint64_t sig_type)
{
    ub_verify_scope guard;
    return orig_VerifyCarrierBundleSignatureForType(path, sig_type);
}

__attribute__((used))
static const struct {
    const void *replacement;
    const void *replacee;
} _interpose_dictAfterMergingPlistsAtPath __attribute__((section("__DATA,__interpose"))) = {
    (const void *)(uintptr_t)&ub_dictAfterMergingPlistsAtPath,
    (const void *)(uintptr_t)&orig_dictAfterMergingPlistsAtPath,
};

__attribute__((used))
static const struct {
    const void *replacement;
    const void *replacee;
} _interpose_VerifyCarrierBundleSignature __attribute__((section("__DATA,__interpose"))) = {
    (const void *)(uintptr_t)&ub_VerifyCarrierBundleSignature,
    (const void *)(uintptr_t)&orig_VerifyCarrierBundleSignature,
};

__attribute__((used))
static const struct {
    const void *replacement;
    const void *replacee;
} _interpose_VerifyCarrierBundleSignatureForType __attribute__((section("__DATA,__interpose"))) = {
    (const void *)(uintptr_t)&ub_VerifyCarrierBundleSignatureForType,
    (const void *)(uintptr_t)&orig_VerifyCarrierBundleSignatureForType,
};
