#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <vector>

using ifnet_t = void *;
using IOLock = int;
using IOSimpleLock = int;

#define nload(x) __atomic_load_n(&(x), __ATOMIC_ACQUIRE)
#define nstore(x, v) __atomic_store_n(&(x), v, __ATOMIC_RELEASE)
static inline void IOLockLock(IOLock *) {}
static inline void IOLockUnlock(IOLock *) {}
static inline void IOSimpleLockLock(IOSimpleLock *) {}
static inline void IOSimpleLockUnlock(IOSimpleLock *) {}

static int lk73_val = 1;
static IOLock *lk73 = &lk73_val;
static int gIpcUp = 1;
static int32_t native_modem_ipa[4] = {};
constexpr unsigned IFatalMs = 0;
constexpr unsigned QData = 1, QDelClient = 6;
constexpr unsigned kCtrlPort = 0xfffffffeU, kLocalNode = 1, kBcastNode = 0xffffffffU;
constexpr unsigned kTxMax = 4160;
constexpr unsigned kEvMGlink = 1;
constexpr int QcomGlinkOk = 0, QcomGlinkArgument = -1;
#define IOMallocData(sz) malloc(sz)
#define IOFreeData(p, sz) free(p)
struct TxSlot { uint32_t len; uint8_t data[kTxMax]; uint32_t lag, expRow; };
static unsigned cellPhysical = 1;
static int gGlinkM = 0;
static void *gIpc = nullptr;
static struct Ev79 {
    unsigned uim = 0, revoked = 0, slot = 0;
    void note(unsigned, unsigned, unsigned, const uint8_t *, unsigned) {}
} ev79;

static uint32_t gNow = 0;
static uint32_t dMs(uint64_t since) { return since ? gNow - (uint32_t)since : gNow; }
static uint32_t wakeCalls = 0;
static void wake(unsigned) { ++wakeCalls; }

struct TxFrame {
    unsigned type, sp, dn, dp;
    std::vector<uint8_t> data;
};
static std::vector<TxFrame> gTx;
static unsigned gTxCount = 0;
[[maybe_unused]] static inline void p32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
[[maybe_unused]] static inline uint32_t g32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
[[maybe_unused]] static inline void sample79() {}
static inline int qcom_glink_send(void *, void *, const uint8_t *d, uint32_t l) {
    TxFrame f{77, 0, 0, 0, {}};
    if (d && l) f.data.assign(d, d + l);
    gTx.push_back(std::move(f));
    return QcomGlinkOk;
}
static inline void qrtrSend(unsigned type, unsigned sp, unsigned dn, unsigned dp, const void *d, unsigned n) {
    ++gTxCount;
    TxFrame f{type, sp, dn, dp, {}};
    const auto *p = static_cast<const uint8_t *>(d);
    if (p && n) f.data.assign(p, p + n);
    gTx.push_back(std::move(f));
}

