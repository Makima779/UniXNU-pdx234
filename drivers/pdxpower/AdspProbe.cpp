static void drainRemote76();
// SPDX-License-Identifier: BSD-2-Clause-Patent
// The audio DSP (ADSP, LPASS) of the sheng board: boot argument adsp=1 surveys what the boot stages left (SMEM partition and items,
// the DSP's SMP2P state, the AOSS mailbox, the RSC, the command database) and writes nothing; adsp=2 starts the DSP and brings up
// GLINK so the battery manager (PMIC GLINK) and the audio services (GPR) can talk to it.
//
// Devicetree facts: remoteproc@6800000 (qcom,sm8550-adsp-pas), PAS id 1 for adsp.mbn in adspslpi 0x9ea00000 + 0x4680000 and id 36 for
// adsp_dtb.mbn in q6-adsp-dtb 0x9e980000 + 0x80000; proxy power domains lcx and lmx (RPMh ARC lcx.lvl, lmx.lvl) and the AOSS load_state
// "adsp"; SMEM 0x81d00000 + 0x200000 with TCSR mutex 3 (0x1f40000, stride 0x1000); SMP2P items 443 (in) and 429 (out), remote pid 2,
// entries "master-kernel" (bit 0 stop) and "slave-kernel" (fatal 0, ready 1, handover 2, stop ack 3); IPCC 0x408000 (SPI 229): LPASS
// client 3 with signal 0 GLINK and 2 SMP2P, AOP client 0 signal 0; GLINK items 478 (descriptor), 479 (our FIFO), 480 (the DSP's FIFO);
// AOSS message RAM 0xc300000 + 0x400; apps RSC DRV 2 at 0x17a20000 with TCS block at +0xd00 and its interrupt SPI 5; cmd-db 0x81c60000.
//
// Design: one kernel thread owns every step and all protocol state. Interrupt handlers only acknowledge their hardware, record which
// doorbell rang and wake the thread; the thread waits on that event with a deadline for each step (QMP 1 s per phase, RPMh 100 ms, DSP
// ready 5 s) and then sleeps until the next doorbell or client send. Nothing spins on a register in a loop, and no lock is held across a
// wait. Clients (ShengAdsp.h) register channels and queue sends from any thread; their callbacks run on this thread.
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <kern/thread.h>
#include <sys/errno.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include "../src/gnss/bridge/PdxGnssBridge.h"
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/c++/OSData.h>
#include <sys/kern_event.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_media.h>
#include <net/if_ether.h>
#include <net/kpi_interface.h>
#include <net/kpi_protocol.h>
extern "C" {
#include <net/bpf.h>
#include <sys/kpi_socket.h>
#include <net/route.h>
}
#include <net/if_types.h>
#include <netinet/in.h>
#include <sys/kpi_mbuf.h>
extern "C" int cellKev(struct kev_msg *) __asm__("_kev_post_msg");
struct pdx_if_bw136 { uint64_t eff_bw, max_bw; };
extern "C" errno_t pdx_ifnet_set_bw136(ifnet_t, pdx_if_bw136 *, pdx_if_bw136 *) __asm__("_ifnet_set_bandwidths");
#ifndef IFEF_ENQUEUE_MULTI
#define IFEF_ENQUEUE_MULTI 0x00000002u
#endif

// Same declaration as WifiNet.cpp: the only metaclass/structor definitions live there.
// Its initializer runs late. Inherit that runtime identity without an early metaclass.
class IONetworkInterface : public IOService { OSDeclareDefaultStructors(IONetworkInterface); };
class PdxWired final : public IONetworkInterface {
public:
    PdxWired() : IONetworkInterface(IONetworkInterface::metaClass) {}
};
static_assert(sizeof(PdxWired)==sizeof(IONetworkInterface), "no additional storage");
#include <pexpert/pexpert.h>
extern "C" {
extern volatile uint32_t native_data_persist_state, native_data_persist_header;
extern volatile uint64_t native_data_persist_errors;
}
extern "C" void pdx_scm_enter(void);
extern "C" void pdx_scm_exit(void);
extern "C" {
#include "ModemGlink.h"
// NM-DAILY-G P1/P15: [0] TX stalls, [1] doorbells rung again, [2] stalls recovered, [3] longest stall in 500 ms steps,
// [4] calls to re-arm the data call pending, [5] re-armed, [6] given up, [7] tries; inject: TX doorbells to lose.
extern "C" {volatile uint32_t native_modem_heal[8],native_modem_tx_inject;}
#include "QcomMdt.h"
#include "QcomQmp.h"
#include "QcomRpmh.h"
#include "QcomScm.h"
#include "QcomSmem.h"
#include "QcomSmp2p.h"
#include "ShengAdsp.h"
#include "SonyRpmh.h"
#include "../pdxaudio/AppsSmmuLock.h"  // NM-R72 c22
#include "../pdxaudio/SmmuBypass.h"    // NM-R72 c22
int sheng_fw_open(const char *path, void **handle, uint64_t *size);
int sheng_fw_read(void *handle, uint64_t offset, void *to, size_t length);
void sheng_fw_close(void *handle);
void sheng_fw_select(int slot);
int pdx_modem_cat(int slot, const char *path, char *out, unsigned size);
int pdx_efs_load(const char *name, uint8_t **data, uint64_t *size);  // NM-R72 c6
void *pdx_modem_fopen(const char *path, uint64_t *size);  // NM-R72 c8: tftp /readonly/firmware/<path> from the firmware partition
int pdx_modem_fread(void *file, uint64_t offset, void *to, uint32_t length);
void pdx_modem_fclose(void *file);
}

extern "C" int armcpu_spi_attach(uint32_t, bool, void (*)(void *), void *, uint32_t *, uint64_t *) __attribute__((weak_import));
extern "C" int armcpu_spi_mask(uint32_t, bool) __attribute__((weak_import));
// [0] stage (see Stage; negative: the step that failed), [1] last error, [2] IPCC interrupts, [3] the DSP's slave-kernel bits (-1 no
// item), [4] items (bit 0 SMP2P in 443, 1 out 429, 2 GLINK 478, 3 479, 4 480, 8 our partition, 9 global partition), [5] QMP state | AOSS
// link bits << 8, [6] RSC DRV id, [7] adsp.mbn KiB, [8] ms from the start call to "ready", [9] GLINK messages in, [10] out, [11] channels
// up (bit per client) | version agreed << 14 | link broken << 15, [12] channel opens nobody serves, [13] last SCM x0, [14] its x1,
// [15] votes: lcx index | lmx index << 8 | RSC done interrupts << 16
extern "C" {volatile int32_t native_adsp_stats[16]; char native_adsp_text[96];}
// NM-R72 modem (MPSS): [0] stage (negative: failed step), [1] error, [2] MPSS doorbells, [3] slave-kernel bits (-1 none), [4] items
// (bit 0 in 435, 1 out 428, 2..4 GLINK 478..480, 8 apps-modem partition), [5] image span KiB, [6] modem KiB, [7] dtb KiB, [8] ms to
// ready, [9] GLINK in, [10] out, [11] version agreed | broken << 1, [12] unknown opens, [13] SCM x0, [14] x1, [15] cx | mss << 8
extern "C" {volatile int32_t native_modem_stats[16]; char native_modem_text[160]; volatile int pdx_modem_limit = 99;}

// Shared with the baseband launch hook below. No process lookups on the GLINK path.
extern "C" int pdx_cc_pid71;
static unsigned runs61;
static void dispatchReopenC3();

namespace pdx { namespace see { void drain(QcomGlink *); void startEndpoint(QcomGlink *,void (*)()); }}

namespace {
enum Stage {
    StMapped = 1, StSurveyed = 2, StFirmware = 3, StSmp2p = 4, StDoorbells = 5, StLoadState = 6, StRails = 7, StDtb = 8, StLoaded = 9,
    StStarted = 10, StReady = 11, StGlink = 12, StChannel = 13,
};
constexpr uint64_t kSmem = 0x81d00000, kSmemSize = 0x200000, kMutex = 0x1f40000 + 3 * 0x1000, kIpcc = 0x408000, kAoss = 0xc300000;
constexpr uint64_t kRscDrv = 0x17a20000, kRscTcs = 0xd00, kCmdDb = 0x81c60000, kCmdDbSize = 0x20000;
constexpr uint64_t kAdspBase = 0x9ea00000, kAdspSize = 0x4080000, kDtbBase = 0x9e980000, kDtbSize = 0x80000;
constexpr uint32_t kPasAdsp = 1, kPasDtb = 36, kRemotePid = 2, kItemIn = 443, kItemOut = 429, kItemCrash = 423;
constexpr uint32_t kItemGlinkDesc = 478, kItemGlinkTx = 479, kItemGlinkRx = 480, kGlinkFifo = 0x4000;
constexpr uint32_t kSpiIpcc = 229, kSpiRsc = 5;
constexpr uint32_t kFatal = 1u << 0, kReady = 1u << 1, kHandover = 1u << 2;
constexpr uint32_t kEvSmp2p = 1, kEvGlink = 2, kEvAop = 4, kEvRsc = 8, kEvSend = 16, kEvMSmp2p = 32, kEvMGlink = 64;
constexpr uint32_t kIpccMpss = 2;  // NM-R72: IPCC client of the modem (MPSS)
constexpr unsigned kClients = 4, kQueue = 8;

struct Window {IOMemoryMap *map; volatile uint8_t *va;};
bool mapWindow(Window &w, uint64_t base, uint64_t size, IOOptionBits cache = kIOMapInhibitCache) {
    IODeviceMemory *memory = IODeviceMemory::withRange(base, size);
    w.map = memory ? memory->map(kIOMapAnywhere | cache) : nullptr;
    if (memory) memory->release();
    w.va = w.map ? reinterpret_cast<volatile uint8_t *>(w.map->getVirtualAddress()) : nullptr;
    return w.va != nullptr;
}
void unmap(Window &w) {if (w.map) w.map->release(); w = {};}
uint32_t rd(const Window &w, uint64_t at) {return *reinterpret_cast<volatile uint32_t *>(w.va + at);}
void wr(const Window &w, uint64_t at, uint32_t value) {*reinterpret_cast<volatile uint32_t *>(w.va + at) = value; __asm__ volatile("dsb sy" ::: "memory");}
void fail(int step, int error) {native_adsp_stats[1] = error; native_adsp_stats[0] = -step;}
// PDX234 single step: the thread waits after reaching stage pdx_adsp_limit (up to the load; the running DSP is never held).
}  // namespace
extern "C" {volatile int pdx_adsp_limit = 3;
// NM-R39: sub-steps of the DSP image load (stage 9): the thread waits after 1 INIT_IMAGE, 2 MEM_SETUP, 3 one page written while
// pdx_adsp_sub is below that number (0: also before INIT_IMAGE). 9 (the default) never waits.
volatile int pdx_adsp_sub = 9;
volatile bool pdx_adsp_trace;}
namespace {
void stage(int value) {
    native_adsp_stats[0] = value;
    while (value >= 3 && value <= 9 && value >= pdx_adsp_limit) IOSleep(50);
}
void subGate(int step, const char *fmt, unsigned long long a, unsigned long long b, unsigned long long c) {
    snprintf(native_adsp_text, sizeof native_adsp_text, fmt, a, b, c);
    while (step >= pdx_adsp_sub && pdx_adsp_sub < 9) IOSleep(50);
}
void note(const char *prefix, const char *text) {
    size_t at = 0;
    for (; prefix[at] && at < sizeof native_adsp_text - 1; ++at) native_adsp_text[at] = prefix[at];
    for (size_t i = 0; text[i] && at < sizeof native_adsp_text - 1; ++i) native_adsp_text[at++] = text[i];
    native_adsp_text[at] = 0;
}

Window gSmemW, gMutex, gIpcc, gAoss, gRsc;
QcomSmem gSmem;
QcomSmemPartition gPart;
QcomSmp2p gP2p;
int gStopEntry = -1;
QcomQmp gQmp;
QcomGlink gGlink;
bool gGlinkStarted;
QcomRscLayout gLayout;
uint32_t gRscIrqBits;
volatile uint32_t gPending, gRscDone;

// ---- clients ----
struct Message {uint32_t length; uint8_t data[SHENG_ADSP_MAX_MESSAGE];};
}  // namespace
extern "C" {volatile int32_t native_adsp_audio[8];}
struct ShengAdspChannel {
    char name[QCOM_GLINK_NAME];
    uint32_t intent_size, intent_count;
    int initiator;
    ShengAdspClient client;
    void *context;
    uint8_t *storage;
    QcomGlinkChannel *glink;
    Message *queue;  // kQueue slots
    uint32_t head, count;
};
namespace {
ShengAdspChannel gClients[kClients];
uint32_t gClientCount;
IOLock *gClientLock;

void wake(uint32_t bits) {
    __atomic_fetch_or(&gPending, bits, __ATOMIC_RELEASE);
    thread_wakeup((event_t)&gPending);
}

// ---- interrupts: acknowledge, record, wake ----
#include "ModemLoss.inc"
#include "PdxGa5Trace.h"
void ipccIrq(void *) {
    uint32_t bits = 0;
    for (unsigned n = 0; n < 32; ++n) {
        const uint32_t id = rd(gIpcc, QCOM_IPCC_RECV_ID);
        if (id == QCOM_IPCC_NONE) break;
        wr(gIpcc, QCOM_IPCC_RECV_CLEAR, id);
        if(n==31)lossNote(lossFull);
        if (id == qcom_ipcc_id(QCOM_IPCC_CLIENT_LPASS, QCOM_IPCC_SIGNAL_SMP2P)) bits |= kEvSmp2p;
        else if (id == qcom_ipcc_id(QCOM_IPCC_CLIENT_LPASS, QCOM_IPCC_SIGNAL_GLINK_QMP)) bits |= kEvGlink;
        else if (id == qcom_ipcc_id(QCOM_IPCC_CLIENT_AOP, QCOM_IPCC_SIGNAL_GLINK_QMP)) bits |= kEvAop;
        else if (id == qcom_ipcc_id(kIpccMpss, QCOM_IPCC_SIGNAL_SMP2P)) {lossNote(lossSmp); bits |= kEvMSmp2p; native_modem_stats[2] = native_modem_stats[2] + 1;}
        else if (id == qcom_ipcc_id(kIpccMpss, QCOM_IPCC_SIGNAL_GLINK_QMP)) {lossNote(lossIrq); Ga5Trace::put(ga5.irqAt,lossClock()); bits |= kEvMGlink; native_modem_stats[2] = native_modem_stats[2] + 1;}
    }
    native_adsp_stats[2] = native_adsp_stats[2] + 1;
    if (bits) wake(bits);
}
void rscIrq(void *) {
    const uint32_t status = rd(gRsc, kRscTcs + gLayout.irq_status) & gRscIrqBits;
    if (!status) return;
    wr(gRsc, kRscTcs + gLayout.irq_clear, status);
    __atomic_fetch_or(&gRscDone, status, __ATOMIC_RELEASE);
    native_adsp_stats[15] = native_adsp_stats[15] + (1 << 16);
    wake(kEvRsc);
}

// Waits for an event up to ms milliseconds; returns the event bits (0: the deadline passed).
uint32_t waitEvents(uint32_t ms) {
    uint32_t bits = __atomic_exchange_n(&gPending, 0, __ATOMIC_ACQ_REL);
    if (bits) return bits;
    assert_wait_timeout((event_t)&gPending, THREAD_UNINT, ms, kMillisecondScale);
    bits = __atomic_exchange_n(&gPending, 0, __ATOMIC_ACQ_REL);
    if (bits) {clear_wait(current_thread(), THREAD_AWAKENED); return bits;}
    thread_block(THREAD_CONTINUE_NULL);
    return __atomic_exchange_n(&gPending, 0, __ATOMIC_ACQ_REL);
}

void ring(uint32_t client, uint32_t signal) {wr(gIpcc, QCOM_IPCC_SEND, qcom_ipcc_id(client, signal));}
void kickAop(void *) {ring(QCOM_IPCC_CLIENT_AOP, QCOM_IPCC_SIGNAL_GLINK_QMP);}
void kickGlink(void *) {ring(QCOM_IPCC_CLIENT_LPASS, QCOM_IPCC_SIGNAL_GLINK_QMP);}
void kickSmp2p() {ring(QCOM_IPCC_CLIENT_LPASS, QCOM_IPCC_SIGNAL_SMP2P);}

// ---- SMEM helpers (allocation under the TCSR hardware mutex) ----
bool lockSmem() {
    // The mutex is held only for the few writes of one allocation by whichever processor has it; it is tried a bounded number of times.
    for (unsigned i = 0; i < 1000; ++i) {
        wr(gMutex, 0, 1);
        if (rd(gMutex, 0) == 1) return true;
        IODelay(10);
    }
    return false;
}
void unlockSmem() {wr(gMutex, 0, 0);}
int allocItem(uint16_t item, uint32_t size) {
    if (!lockSmem()) return -16;
    const int rc = qcom_smem_alloc(&gSmem, &gPart, item, size);
    unlockSmem();
    return rc == QcomSmemExists ? 0 : rc;
}
volatile uint8_t *item(uint16_t id, uint32_t *size) {
    uint32_t at = 0, bytes = 0;
    if (qcom_smem_find(&gSmem, &gPart, id, &at, &bytes)) return nullptr;
    if (size) *size = bytes;
    return gSmemW.va + at;
}

void readCrashReason() {
    QcomSmemPartition global;
    uint32_t at = 0, size = 0;
    if (qcom_smem_partition(&gSmem, QCOM_SMEM_HOST_GLOBAL, QCOM_SMEM_HOST_GLOBAL, &global) ||
        qcom_smem_find(&gSmem, &global, kItemCrash, &at, &size) || !size)
        return;
    char text[80];
    size_t n = 0;
    for (; n < sizeof text - 1 && n < size; ++n) {const char c = (char)gSmemW.va[at + n]; if (!c) break; text[n] = c >= 32 && c < 127 ? c : '.';}
    text[n] = 0;
    if (n) note("crash: ", text);
}

// ---- the survey (adsp=1 and the first step of 2): reads only ----
void survey() {
    int32_t bits = 0;
    if (!qcom_smem_partition(&gSmem, QCOM_SMEM_HOST_APPS, kRemotePid, &gPart)) {
        bits |= 1 << 8;
        const uint16_t ids[5] = {kItemIn, kItemOut, kItemGlinkDesc, kItemGlinkTx, kItemGlinkRx};
        for (unsigned i = 0; i < 5; ++i) if (item(ids[i], nullptr)) bits |= 1 << i;
    }
    QcomSmemPartition global;
    if (!qcom_smem_partition(&gSmem, QCOM_SMEM_HOST_GLOBAL, QCOM_SMEM_HOST_GLOBAL, &global)) bits |= 1 << 9;
    native_adsp_stats[4] = bits;
    native_adsp_stats[3] = -1;
    if (volatile uint8_t *in = item(kItemIn, nullptr)) {
        QcomSmp2p view = {};
        view.in = reinterpret_cast<volatile uint32_t *>(in);
        view.local_pid = 0; view.remote_pid = kRemotePid;
        const int index = qcom_smp2p_check_in(view.in, 0, kRemotePid) ? -1 : qcom_smp2p_find_in(&view, "slave-kernel");
        if (index >= 0) native_adsp_stats[3] = (int32_t)qcom_smp2p_in_value(&view, index);
    }
    const uint32_t up = 0xffff;
    native_adsp_stats[5] = (rd(gAoss, 0) == 0x4d41494cu ? 1 : 0) << 12 | (rd(gAoss, 0xc) == up) << 8 | (rd(gAoss, 0x24) == up) << 9 |
                           (rd(gAoss, 0x14) == up) << 10 | (rd(gAoss, 0x2c) == up) << 11;
    native_adsp_stats[6] = (int32_t)rd(gRsc, 0);
    readCrashReason();
}

void service(uint32_t bits);

// ---- RPMh proxy votes ----
bool readCmdDb(uint8_t *copy) {
    Window db = {};
    if (!mapWindow(db, kCmdDb, kCmdDbSize)) return false;
    for (uint64_t i = 0; i < kCmdDbSize; i += 4) {const uint32_t w = rd(db, i); memcpy(copy + i, &w, 4);}
    unmap(db);
    return true;
}
QcomRpmhResource gLcx, gLmx;
int gTcs = -1;

// Votes both rails to the given ARC index pair through active TCS 1 and waits up to 100 ms for its done interrupt. The active TCSs are 0
// to 2 (tcs-config lists the active type first); the WiFi bring-up sends through TCS 0, so the two never share one. A request whose done
// interrupt is not seen still counts (bit 15 of [15]): the WiFi rails show such requests take effect.
// PDX234: votes go through the Sony RPMh owner code, which only ever claims an idle active TCS of DRV 2.
uint32_t rpmhRd(void *c, uint32_t o) {return *reinterpret_cast<volatile uint32_t *>(static_cast<volatile uint8_t *>(c) + o);}
void rpmhWr(void *c, uint32_t o, uint32_t v) {*reinterpret_cast<volatile uint32_t *>(static_cast<volatile uint8_t *>(c) + o) = v; __asm__ volatile("dsb sy" ::: "memory");}
void rpmhDelay(void *, unsigned us) {IODelay(us);}
sony_rpmh gSonyRpmh;
bool gSonyRpmhUp;
int vote(uint32_t lcx, uint32_t lmx) {
    if (!gSonyRpmhUp) {
        const sony_rpmh_io io = {const_cast<uint8_t *>(gRsc.va), rpmhRd, rpmhWr, rpmhDelay, nullptr};
        const int rc = sony_rpmh_init(&gSonyRpmh, &io, (uint32_t)kRscTcs, 2, 0x7u);
        if (rc) return rc;
        gSonyRpmhUp = true;
    }
    uint32_t value = lcx;
    int rc = sony_rpmh_transfer(&gSonyRpmh, gLcx.address, true, &value);
    value = lmx;
    if (!rc) rc = sony_rpmh_transfer(&gSonyRpmh, gLmx.address, true, &value);
    native_adsp_stats[15] = (native_adsp_stats[15] & ~0xffff) | (int32_t)(lcx | lmx << 8 | (rc ? 1u << 15 : 0));
    return rc;
}

// ---- secure world calls ----
struct ScmResult {int64_t x0; uint64_t x1, x2, x3;};
ScmResult scmSvc(uint32_t svc, uint32_t command, uint32_t arginfo, uint64_t a, uint64_t b, uint64_t c, uint64_t ext);
ScmResult scm(uint32_t command, uint32_t arginfo, uint64_t a, uint64_t b, uint64_t c) {return scmSvc(QCOM_SCM_SVC_PIL, command, arginfo, a, b, c, 0);}
ScmResult gLastScm;
uint64_t gMetaMask = 0xfffffffffffff000ull;
ScmResult scmSvc(uint32_t svc, uint32_t command, uint32_t arginfo, uint64_t a, uint64_t b, uint64_t c, uint64_t ext) {
    ScmResult result = {-1, 0, 0, 0};
    pdx_scm_enter();
    for (unsigned busy = 0; busy < 20; ++busy) {
        uint64_t function = qcom_scm_fn(svc, command), session = 0;
        unsigned resumes = 0;
        for (;;) {
            register uint64_t x0 __asm__("x0") = function, x1 __asm__("x1") = arginfo, x2 __asm__("x2") = a, x3 __asm__("x3") = b,
                              x4 __asm__("x4") = c, x5 __asm__("x5") = ext, x6 __asm__("x6") = session, x7 __asm__("x7") = 0;
            __asm__ volatile("smc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6), "+r"(x7)
                             :: "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory");
            result = {(int64_t)x0, x1, x2, x3};
            if ((int64_t)x0 != QCOM_SCM_INTERRUPTED || ++resumes > 100000) break;
            function = QCOM_SCM_INTERRUPTED;  // resume the interrupted call in its session
            session = x6;
        }
        if (result.x0 != QCOM_SCM_V2_EBUSY) break;
        IOSleep(30);
    }
    pdx_scm_exit();
    native_adsp_stats[13] = (int32_t)result.x0;
    native_adsp_stats[14] = (int32_t)result.x1;
    gLastScm = result;
    return result;
}
bool scmOk(const ScmResult &r) {return r.x0 == 0 && r.x1 == 0;}

void cleanToPoc(const void *start, size_t length) {
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    const uintptr_t line = static_cast<uintptr_t>(4) << ((ctr >> 16) & 15);
    for (uintptr_t a = reinterpret_cast<uintptr_t>(start) & ~(line - 1); a < reinterpret_cast<uintptr_t>(start) + length; a += line)
        __asm__ volatile("dc civac, %0" :: "r"(a) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");
}

// ---- a firmware image: parsed from its file, metadata handed over, segments written into the carveout ----
struct Image {  // plain data, zero at start: the two live in static storage (a few KiB of header table each, kept off the stack)
    void *file;
    uint64_t size;
    QcomMdtImage mdt;
    IOBufferMemoryDescriptor *meta;
};
Image gDtbImage, gAdspImage, gMdtbImage, gModemImage, gCdspImage;
int fileRead(void *context, uint64_t offset, void *to, size_t length) {return sheng_fw_read(context, offset, to, length);}
void release(Image &image) {
    if (image.file) sheng_fw_close(image.file);
    if (image.meta) image.meta->release();
    image.file = nullptr; image.meta = nullptr;
}
int openImage(Image &image, const char *path) {
    int rc = sheng_fw_open(path, &image.file, &image.size);
    if (rc) {image.file = nullptr; return rc;}
    rc = qcom_mdt_parse(&image.mdt, image.size, fileRead, image.file);
    return rc ? 1000 - rc : 0;
}
void ioCopy(uint8_t *to, const uint8_t *from, size_t n);
void ioZero(uint8_t *to, size_t n);
// NM-R72 c5: TrustZone refuses the modem's metadata in a page above 4 GiB with 0xffcfffbb (nx789j: Android takes it from a CMA
// with alloc-ranges 0..4 GiB), and every page this kernel owns lies above 4 GiB (MEM physBase=0x980004000), so the mask of flag 8
// never helped. gMetaLow stages it in conventional low DRAM nothing uses after boot (0xC7CC0000-0xD4D00000, the gap the audio DSP
// buffer at 0xd0000000 comes from), mapped write-combined: zero, plain stores, dsb sy, then INIT_IMAGE. A fresh 64 KiB slot per
// call: a page TrustZone took for an image never shut down is not written again.
constexpr uint64_t kMetaLow = 0xd0200000, kMetaSlot = 0x10000;
constexpr unsigned kMetaSlots = 60;  // up to 0xd0600000
bool gMetaLow;
unsigned gMetaNext;
uint64_t gMetaPhys;
int stageLow(Image &image, uint64_t bytes, uint64_t &phys) {
    if (bytes > kMetaSlot) return -27;
    if (gMetaNext >= kMetaSlots) return -28;
    phys = kMetaLow + kMetaSlot * gMetaNext++;
    uint8_t *bounce = static_cast<uint8_t *>(IOMallocData(bytes));
    if (!bounce) return -12;
    int rc = qcom_mdt_metadata(&image.mdt, fileRead, image.file, bounce, bytes) ? -5 : 0;
    Window w = {};
    if (!rc && !mapWindow(w, phys, kMetaSlot, kIOMapWriteCombineCache)) rc = -12;
    if (!rc) {
        uint8_t *va = const_cast<uint8_t *>(w.va);
        ioZero(va, kMetaSlot);
        ioCopy(va, bounce, bytes);
        __asm__ volatile("dsb sy" ::: "memory");
        unmap(w);
    }
    IOFreeData(bounce, bytes);
    return rc;
}
// init_image with the metadata in physically contiguous memory, then the memory setup of a relocatable image.
int authenticateHeader(Image &image, uint32_t pas, uint64_t base, bool gated = false, bool setup = true) {
    const uint64_t bytes = qcom_mdt_metadata_size(&image.mdt);
    uint64_t phys = 0;
    gMetaPhys = 0;
    if (gMetaLow) {
        if (const int e = stageLow(image, bytes, phys)) return e;
    } else {
        image.meta = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task, (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous, bytes,
                                                                     gMetaMask);
        if (!image.meta || image.meta->prepare() != kIOReturnSuccess) return -12;
        uint8_t *va = static_cast<uint8_t *>(image.meta->getBytesNoCopy());
        if (qcom_mdt_metadata(&image.mdt, fileRead, image.file, va, bytes)) return -5;
        cleanToPoc(va, bytes);
        phys = image.meta->getPhysicalSegment(0, nullptr, kIOMemoryMapperNone);
    }
    gMetaPhys = phys;
    if (gated) subGate(0, "9- meta=%llx n=%llx span=%llx", bytes, image.mdt.count, qcom_mdt_span(&image.mdt));
    if (!scmOk(scm(QCOM_SCM_PAS_INIT_IMAGE, qcom_scm_args(2, QCOM_SCM_VAL, QCOM_SCM_RW, 0), pas, phys, 0))) return -1;
    if (gated) subGate(1, "9a init ok min=%llx max=%llx rel=%llx", image.mdt.min_address, image.mdt.max_address, image.mdt.relocatable);
    if (setup && image.mdt.relocatable &&
        !scmOk(scm(QCOM_SCM_PAS_MEM_SETUP, qcom_scm_args(3, 0, 0, 0), pas, base, qcom_mdt_span(&image.mdt))))
        return -2;
    if (gated) subGate(2, "9b setup ok base=%llx span=%llx hdr=%llx", base, qcom_mdt_span(&image.mdt), image.mdt.header_size);
    return 0;
}
// NM-R40: the carveout is mapped write-combine; the library bzero (DC ZVA) on it stopped the phone (traced to the first zero fill).
// Plain stores only: bytes up to 8-byte alignment, aligned 64-bit stores, bytes for the tail.
void ioCopy(uint8_t *to, const uint8_t *from, size_t n) {
    volatile uint8_t *d = to;
    for (; n && ((uintptr_t)d & 7); --n) *d++ = *from++;
    for (; n >= 8; n -= 8, d += 8, from += 8) {
        uint64_t w;
        __builtin_memcpy(&w, from, 8);
        *reinterpret_cast<volatile uint64_t *>(d) = w;
    }
    for (; n; --n) *d++ = *from++;
}
void ioZero(uint8_t *to, size_t n) {
    volatile uint8_t *d = to;
    for (; n && ((uintptr_t)d & 7); --n) *d++ = 0;
    for (; n >= 8; n -= 8, d += 8) *reinterpret_cast<volatile uint64_t *>(d) = 0;
    for (; n; --n) *d++ = 0;
}
// NM-R40: trace (sub-steps on) writes the segment and offset into native_adsp_text before every chunk, so the last text read
// over USB before a reset names the chunk that caused it.
int loadSegments(Image &image, uint64_t base, uint64_t size, bool trace = false) {
    Window region = {};
    if (!mapWindow(region, base, size, kIOMapWriteCombineCache)) return -12;
    constexpr size_t kChunk = 256 * 1024;
    uint8_t *bounce = static_cast<uint8_t *>(IOMallocData(kChunk));
    int rc = bounce ? 0 : -12;
    for (unsigned i = 0; !rc && i < image.mdt.count; ++i) {
        const QcomMdtSegment &s = image.mdt.segment[i];
        uint64_t at = 0;
        if (!s.load) continue;
        if (qcom_mdt_place(&image.mdt, i, base, size, &at)) {rc = -7; break;}
        uint8_t *to = const_cast<uint8_t *>(region.va) + at;
        for (uint64_t done = 0; !rc && done < s.file_size;) {
            const size_t n = s.file_size - done < kChunk ? (size_t)(s.file_size - done) : kChunk;
            if (trace) snprintf(native_adsp_text, sizeof native_adsp_text, "9d seg=%u at=%llx +%llx/%llx", i, (unsigned long long)at,
                                (unsigned long long)done, (unsigned long long)s.file_size);
            if (sheng_fw_read(image.file, s.file_offset + done, bounce, n)) {rc = -5; break;}
            ioCopy(to + done, bounce, n);
            done += n;
        }
        if (trace && !rc && s.memory_size > s.file_size)
            snprintf(native_adsp_text, sizeof native_adsp_text, "9d seg=%u at=%llx zero %llx", i, (unsigned long long)(at + s.file_size),
                     (unsigned long long)(s.memory_size - s.file_size));
        if (!rc && s.memory_size > s.file_size) ioZero(to + s.file_size, (size_t)(s.memory_size - s.file_size));
    }
    __asm__ volatile("dsb sy" ::: "memory");
    if (bounce) IOFreeData(bounce, kChunk);
    unmap(region);
    return rc;
}

// NM-R39: writes only the first page of the first loadable segment (9c), then waits at sub-step 3.
int loadFirstPage(Image &image, uint64_t base, uint64_t size) {
    for (unsigned i = 0; i < image.mdt.count; ++i) {
        const QcomMdtSegment &s = image.mdt.segment[i];
        uint64_t at = 0;
        if (!s.load || !s.file_size) continue;
        if (qcom_mdt_place(&image.mdt, i, base, size, &at)) return -7;
        uint8_t *bounce = static_cast<uint8_t *>(IOMallocData(0x1000));
        if (!bounce) return -12;
        const uint64_t off = at & 0xfff, room = 0x1000 - off;
        const size_t n = (size_t)(s.file_size < room ? s.file_size : room);
        int rc = sheng_fw_read(image.file, s.file_offset, bounce, n) ? -5 : 0;
        const uint32_t w0 = *reinterpret_cast<const uint32_t *>(bounce);
        Window page = {};
        if (!rc && !mapWindow(page, base + (at & ~0xfffull), 0x1000, kIOMapWriteCombineCache)) rc = -12;
        if (!rc) {
            ioCopy(const_cast<uint8_t *>(page.va) + off, bounce, n);
            __asm__ volatile("dsb sy" ::: "memory");
            unmap(page);
        }
        IOFreeData(bounce, 0x1000);
        if (rc) return rc;
        subGate(3, "9c page seg=%llx at=%llx w0=%llx", i, at, w0);
        return 0;
    }
    return -7;
}

// ---- events ----
uint32_t gSlave;
bool gHandedOver;
void serviceSmp2p() {
    if (!gP2p.in) {
        if (volatile uint8_t *in = item(kItemIn, nullptr)) gP2p.in = reinterpret_cast<volatile uint32_t *>(in);
        else return;
    }
    uint32_t value = 0, changed = 0;
    if (qcom_smp2p_service(&gP2p, "slave-kernel", &value, &changed)) kickSmp2p();
    gSlave = value;
    native_adsp_stats[3] = (int32_t)value;
    if ((changed & value & kFatal)) readCrashReason();
    if ((value & kHandover) && !gHandedOver) {
        gHandedOver = true;
        vote(0, 0);  // the DSP holds its own votes now
    }
}

void applyClients();
void pumpSends();
void serviceGlink() {
    if (!gGlinkStarted) return;
    if (!gGlink.rx.data) {
        uint32_t size = 0;
        if (volatile uint8_t *rx = item(kItemGlinkRx, &size)) qcom_glink_set_rx(&gGlink, rx, size);
    }
    qcom_glink_poll(&gGlink);
    pumpSends();
    pdx::see::drain(&gGlink);
    uint32_t up = 0;
    for (unsigned i = 0; i < gClientCount; ++i) if (gClients[i].glink && gClients[i].glink->up) up |= 1u << i;
    native_adsp_stats[9] = (int32_t)gGlink.rx_messages;
    native_adsp_stats[10] = (int32_t)gGlink.tx_messages;
    native_adsp_stats[11] = (int32_t)(up | (uint32_t)gGlink.version_agreed << 14 | (uint32_t)gGlink.broken << 15);
    native_adsp_stats[12] = (int32_t)gGlink.unknown_opens;
    if (gGlink.unknown_opens && strncmp(native_adsp_text, "crash: ", 7)) note("open: ", gGlink.unknown_names);
    if (gGlink.version_agreed && native_adsp_stats[0] >= StReady && native_adsp_stats[0] < StGlink) stage(StGlink);
    if (up && native_adsp_stats[0] >= StGlink) stage(StChannel);
}
void serviceModem(uint32_t bits);
constexpr uint32_t kEvBell56=128;
static void serviceBell56();
void service(uint32_t bits) {
    if (bits & (kEvMSmp2p | kEvMGlink)) serviceModem(bits);
    if (bits & kEvBell56) serviceBell56();
    if (bits & kEvAop) qcom_qmp_step(&gQmp);
    if (bits & (kEvSmp2p | kEvGlink)) serviceSmp2p();
    if (bits & (kEvGlink | kEvSend)) {applyClients(); serviceGlink();}
}
// Runs events until done() holds or ms pass; returns done().
template <typename F> bool waitUntil(uint32_t ms, F done) {
    uint64_t deadline;
    clock_interval_to_deadline(ms, kMillisecondScale, &deadline);
    while (!done()) {
        const uint64_t now = mach_absolute_time();
        if (now >= deadline) return done();
        uint64_t left = 0;
        absolutetime_to_nanoseconds(deadline - now, &left);
        service(waitEvents((uint32_t)(left / 1000000) + 1));
    }
    return true;
}

// ---- client glue (DSP thread side) ----
void clientState(void *context, QcomGlinkChannel *, int up) {
    ShengAdspChannel *c = static_cast<ShengAdspChannel *>(context);
    if (c->client.state) c->client.state(c->context, up);
}
void clientReceive(void *context, QcomGlinkChannel *, const uint8_t *data, uint32_t length) {
    ShengAdspChannel *c = static_cast<ShengAdspChannel *>(context);
    if (c->client.receive) c->client.receive(c->context, data, length);
}
void applyClients() {
    if (!gGlinkStarted) return;
    const QcomGlinkClient glue = {clientState, clientReceive};
    IOLockLock(gClientLock);
    for (unsigned i = 0; i < gClientCount; ++i) {
        ShengAdspChannel &c = gClients[i];
        if (!c.glink) c.glink = qcom_glink_channel(&gGlink, c.name, c.intent_size, c.intent_count, c.storage, &glue, &c, c.initiator);
    }
    IOLockUnlock(gClientLock);
}
// The audio channel's send state, for the log: [0] sent, [1] deferred (no intent or FIFO room), [2] refused otherwise, [3] queued now,
// [4] intent asked (0/1), [5] valid remote intents, [6] the largest remote intent, [7] the last deferred length
void noteChannel(const ShengAdspChannel &c, int rc, uint32_t length) {
    if (strcmp(c.name, "adsp_apps")) return;
    if (rc == QcomGlinkOk) native_adsp_audio[0] = native_adsp_audio[0] + 1;
    else if (rc == QcomGlinkAgain) {native_adsp_audio[1] = native_adsp_audio[1] + 1; native_adsp_audio[7] = (int32_t)length;}
    else native_adsp_audio[2] = native_adsp_audio[2] + 1;
    native_adsp_audio[3] = (int32_t)c.count;
    native_adsp_audio[4] = c.glink->intent_asked;
    int32_t valid = 0, largest = 0;
    for (unsigned k = 0; k < QCOM_GLINK_MAX_REMOTE_INTENTS; ++k)
        if (c.glink->remote[k].valid) {++valid; if ((int32_t)c.glink->remote[k].size > largest) largest = (int32_t)c.glink->remote[k].size;}
    native_adsp_audio[5] = valid;
    native_adsp_audio[6] = largest;
}
void pumpSends() {
    for (unsigned i = 0; i < gClientCount; ++i) {
        ShengAdspChannel &c = gClients[i];
        if (!c.glink || !c.glink->up) continue;
        for (;;) {
            IOLockLock(gClientLock);
            if (!c.count) {IOLockUnlock(gClientLock); break;}
            Message *m = &c.queue[c.head];
            IOLockUnlock(gClientLock);
            // Only this thread takes messages off the queue, so m stays valid while the lock is dropped for the send.
            const int rc = qcom_glink_send(&gGlink, c.glink, m->data, m->length);
            noteChannel(c, rc, m->length);
            if (rc != QcomGlinkOk) break;
            IOLockLock(gClientLock);
            c.head = (c.head + 1) % kQueue;
            c.count--;
            IOLockUnlock(gClientLock);
        }
    }
}

// ---- the bring-up ----
bool gIrq;
bool attachIrqs() {
    if (!armcpu_spi_attach) return false;
    int rc = 0;
    for (unsigned tries = 0;; ++tries) {  // the GIC driver may not have started yet (as ButtonProbe found)
        rc = armcpu_spi_attach(32 + kSpiIpcc, false, ipccIrq, nullptr, nullptr, nullptr);
        if (rc != kIOReturnNotReady || tries == 240) break;
        IOSleep(250);
    }
    if (rc) {fail(StDoorbells, rc); return false;}
    const uint32_t enable[3] = {qcom_ipcc_id(QCOM_IPCC_CLIENT_LPASS, QCOM_IPCC_SIGNAL_SMP2P),
                                qcom_ipcc_id(QCOM_IPCC_CLIENT_LPASS, QCOM_IPCC_SIGNAL_GLINK_QMP),
                                qcom_ipcc_id(QCOM_IPCC_CLIENT_AOP, QCOM_IPCC_SIGNAL_GLINK_QMP)};
    for (uint32_t id : enable) wr(gIpcc, QCOM_IPCC_RECV_ENABLE, id);
    gIrq = true;
    return true;
}

// The firmware comes from the device's own firmware partition ("modem:", read in place) or, with adsp-fw=DIR, from DIR/adsp.mbn
// and DIR/adsp_dtb.mbn on a mounted volume. Without the argument the partition is tried first, then the two directories files may be
// installed in. The UFS driver and the Data volume may not be up when this thread starts: a few tries with growing pauses (about two
// minutes in all), not a poll. source gets the source that opened ("modem:" or a directory).
int openPair(Image &dtb, Image &adsp, const char *source, char *path, size_t size) {
    const bool modem = !strcmp(source, "modem:");
    snprintf(path, size, modem ? "%sadsp_dtb" : "%s/adsp_dtb.mbn", source);
    int rc = openImage(dtb, path);
    if (rc) return rc;
    snprintf(path, size, modem ? "%sadsp" : "%s/adsp.mbn", source);
    if ((rc = openImage(adsp, path))) release(dtb);
    return rc;
}
int openFirmware(Image &dtb, Image &adsp, char *path, size_t size, const char *chosen) {
    static const uint32_t pauses[] = {1, 2, 4, 8, 16, 30, 30, 30};
    const char *sources[3] = {"modem:", "", ""};
    const unsigned count = 1;
    if (chosen) sources[0] = chosen;
    int rc = 0;
    for (unsigned i = 0;; ++i) {
        int first = 0;
        for (unsigned s = 0; s < count; ++s) {
            rc = openPair(dtb, adsp, sources[s], path, size);
            if (!rc) return 0;
            if (!s) first = rc;
            if (rc != ENOENT && rc != ENXIO && rc != EIO) return rc;  // found but unusable: no other source is tried
        }
        rc = first;  // the reason the first source failed is the one worth reporting
        if (i == sizeof pauses / sizeof pauses[0]) return rc;
        IOSleep(pauses[i] * 1000);
    }
}

void shutdownDsp(bool dtb, bool adsp) {
    if (adsp) scm(QCOM_SCM_PAS_SHUTDOWN, qcom_scm_args(1, 0, 0, 0), kPasAdsp, 0, 0);
    if (dtb) scm(QCOM_SCM_PAS_SHUTDOWN, qcom_scm_args(1, 0, 0, 0), kPasDtb, 0, 0);
}

bool start() {
    char dir[80] = "";
    const bool chosen = PE_parse_boot_argn("adsp-fw", dir, sizeof dir) && dir[0];
    char path[112];
    Image &dtb = gDtbImage, &adsp = gAdspImage;
    int rc = openFirmware(dtb, adsp, path, sizeof path, chosen ? dir : nullptr);
    if (rc) {note("fw: ", path); fail(StFirmware, rc); return false;}
    native_adsp_stats[7] = (int32_t)(adsp.size >> 10);
    stage(StFirmware);
    if (native_adsp_stats[3] > 0) {fail(StFirmware, -114); release(dtb); release(adsp); return false;}  // running already: left alone

    // Our SMP2P item, before the DSP starts (it looks for it at boot).
    if ((rc = allocItem(kItemOut, QCOM_SMP2P_ITEM_BYTES))) {fail(StSmp2p, rc); release(dtb); release(adsp); return false;}
    qcom_smp2p_init_out(&gP2p, reinterpret_cast<volatile uint32_t *>(item(kItemOut, nullptr)), 0, kRemotePid);
    gStopEntry = qcom_smp2p_add_entry(&gP2p, "master-kernel");
    stage(StSmp2p);
    if (!attachIrqs()) {release(dtb); release(adsp); return false;}
    kickSmp2p();
    stage(StDoorbells);

    qcom_qmp_init(&gQmp, reinterpret_cast<volatile uint32_t *>(gAoss.va), 0x400, kickAop, nullptr);
    for (int phase = 0; phase < 4 && qcom_qmp_step(&gQmp) > 0 && gQmp.state != QcomQmpOpen; ++phase)
        waitUntil(1000, [] {return qcom_qmp_step(&gQmp) == QcomQmpOpen || gQmp.state < 0;});
    native_adsp_stats[5] = (native_adsp_stats[5] & ~0xff) | (gQmp.state & 0xff);
    if (gQmp.state != QcomQmpOpen) {fail(StLoadState, gQmp.state); release(dtb); release(adsp); return false;}
    qcom_qmp_send(&gQmp, "{class: image, res: load_state, name: adsp, val: on}");
    if (!waitUntil(1000, [] {return qcom_qmp_step(&gQmp) == QcomQmpOpen;})) {
        qcom_qmp_abandon(&gQmp);
        fail(StLoadState, -60); release(dtb); release(adsp); return false;
    }
    stage(StLoadState);

    // A copy of the command database, held only while the levels are looked up (a static copy would sit in the kernel's __DATA).
    struct CmdDbCopy {uint8_t *bytes = static_cast<uint8_t *>(IOMallocData(kCmdDbSize)); ~CmdDbCopy() {if (bytes) IOFreeData(bytes, kCmdDbSize);}} copy;
    uint8_t *const db = copy.bytes;
    uint32_t lcx = 0, lmx = 0;
    if (!db || !readCmdDb(db) || qcom_cmd_db_find(db, kCmdDbSize, "lcx.lvl", &gLcx) || qcom_cmd_db_find(db, kCmdDbSize, "lmx.lvl", &gLmx) ||
        qcom_rpmh_level_index(&gLcx, 0xffffffffu, &lcx) || qcom_rpmh_level_index(&gLmx, 0xffffffffu, &lmx)) {
        fail(StRails, -2); release(dtb); release(adsp); return false;
    }
    if ((rc = vote(lcx, lmx))) {fail(StRails, rc); release(dtb); release(adsp); return false;}
    stage(StRails);

    // The DSP's devicetree image first, as its own authenticated image, then the DSP image.
    if ((rc = authenticateHeader(dtb, kPasDtb, kDtbBase)) || (rc = loadSegments(dtb, kDtbBase, kDtbSize)) ||
        (rc = scmOk(scm(QCOM_SCM_PAS_AUTH_AND_RESET, qcom_scm_args(1, 0, 0, 0), kPasDtb, 0, 0)) ? 0 : -3)) {
        fail(StDtb, rc); vote(0, 0); release(dtb); release(adsp); return false;
    }
    stage(StDtb);
    if ((rc = authenticateHeader(adsp, kPasAdsp, kAdspBase, pdx_adsp_sub < 9)) ||
        (pdx_adsp_sub < 9 && (rc = loadFirstPage(adsp, kAdspBase, kAdspSize))) ||
        (rc = loadSegments(adsp, kAdspBase, kAdspSize, pdx_adsp_trace))) {
        fail(StLoaded, rc); shutdownDsp(true, false); vote(0, 0); release(dtb); release(adsp); return false;
    }
    stage(StLoaded);
    const uint64_t began = mach_absolute_time();
    if (!scmOk(scm(QCOM_SCM_PAS_AUTH_AND_RESET, qcom_scm_args(1, 0, 0, 0), kPasAdsp, 0, 0))) {
        fail(StStarted, -3); shutdownDsp(true, false); vote(0, 0); release(dtb); release(adsp); return false;
    }
    stage(StStarted);
    const bool ready = waitUntil(5000, [] {return (gSlave & (kReady | kFatal)) != 0;});
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time() - began, &ns);
    native_adsp_stats[8] = (int32_t)(ns / 1000000);
    release(dtb);
    release(adsp);  // the metadata may go once the images are authenticated
    if (!ready || (gSlave & kFatal)) {
        readCrashReason();
        fail(StReady, ready ? -5 : -60);
        shutdownDsp(true, true);
        if (!gHandedOver) vote(0, 0);
        return false;
    }
    stage(StReady);
    return true;
}

bool startGlink() {
    int rc = allocItem(kItemGlinkDesc, 32);
    if (!rc) rc = allocItem(kItemGlinkTx, kGlinkFifo);
    uint32_t size = 0;
    volatile uint8_t *desc = item(kItemGlinkDesc, nullptr), *txf = item(kItemGlinkTx, &size);
    if (rc || !desc || !txf) {fail(StGlink, rc ? rc : -2); return false;}
    volatile uint32_t *d = reinterpret_cast<volatile uint32_t *>(desc);
    // Descriptor words: our FIFO's tail and head, then the DSP's FIFO's tail and head.
    const QcomGlinkFifo tx = {&d[1], &d[0], txf, size}, rx = {&d[3], &d[2], nullptr, 0};
    qcom_glink_init(&gGlink, tx, rx, kickGlink, nullptr);
    gGlinkStarted = true;
    applyClients();
    pdx::see::startEndpoint(&gGlink, []{ wake(kEvSend); });
    serviceGlink();
    return true;
}

volatile unsigned gMode;
volatile uint32_t gModemRequest;
volatile bool gModemBusy;
void modemStart();
uint32_t lagWait(uint32_t ms);
bool lagDue();
void adspThread(void *, wait_result_t) {
    thread_set_thread_name(current_thread(), "adsp");
    const unsigned mode = gMode;
    if (!mapWindow(gSmemW, kSmem, kSmemSize) || !mapWindow(gMutex, kMutex, 0x1000) || !mapWindow(gIpcc, kIpcc, 0x1000) ||
        !mapWindow(gAoss, kAoss, 0x1000) || !mapWindow(gRsc, kRscDrv, 0x10000)) {
        fail(StMapped, -12);
        return;
    }
    gSmem = {gSmemW.va, (uint32_t)kSmemSize};
    gLayout = qcom_rsc_layout(rd(gRsc, 0));
    stage(StMapped);
    survey();
    stage(StSurveyed);
    if (mode < 2 || !start() || !startGlink()) return;
    // From here on the thread only answers doorbells and client sends; with nothing pending it sleeps without a deadline, except while
    // a send waits for an intent or FIFO room (then it looks again every second).
    for (;;) {
        bool pending = false;
        for (unsigned i = 0; i < gClientCount; ++i) pending |= gClients[i].count != 0;
        uint32_t bits = waitEvents(lagWait(pending ? 1000 : 3600u * 1000u)) | (pending ? kEvSend : 0);
        if (lagDue()) bits |= kEvMGlink;  // c120
        service(bits);
        if (__atomic_exchange_n(&gModemRequest, 0u, __ATOMIC_ACQ_REL)) {modemStart(); __atomic_store_n(&gModemBusy,false,__ATOMIC_RELEASE);}
    }
}
// ===== NM-R72: the modem (MPSS), on this same thread (it shares the IPCC interrupt, the AOSS mailbox and the RSC with the DSP) =====
// Devicetree facts (sm8550.dtsi remoteproc@4080000, qcom,sm8550-mpss-pas): PAS id 4 for modem.mdt in mpss 0x8a800000 + 0x10800000, id
// 0x26 for modem_dtb.mdt in q6_mpss_dtb 0x9b000000 + 0x80000; mpss_dsm 0xd4d00000 + 0x3300000 hyp-assigned from HLOS (VMID 3) to MSS_MSA
// (VMID 15, read-write); proxy power domains cx and mss (cx.lvl, mss.lvl); AOSS load_state "modem"; SMP2P items 435 (in) and 428 (out),
// remote pid 1; IPCC client 2 (MPSS); GLINK items 478..480 in the apps-modem SMEM partition; crash reason item 421. Nothing here touches
// the EFS partitions: without rmtfs on our side the modem cannot read or write them.
constexpr uint64_t kModemBase = 0x8a800000, kModemSize = 0x10800000, kMdtbBase = 0x9b000000, kMdtbSize = 0x80000;
constexpr uint64_t kDsmBase = 0xd4d00000, kDsmSize = 0x3300000;
constexpr uint32_t kPasModem = 4, kPasMdtb = 0x26, kModemPid = 1, kMItemIn = 435, kMItemOut = 428, kMItemCrash = 421;
constexpr uint32_t kPasCdsp = 18;
enum MStage {
    MSurveyed = 1, MFirmware = 2, MSmp2p = 3, MDoorbells = 4, MLoadState = 5, MRails = 6, MAssigned = 7, MDtb = 8, MLoaded = 9,
    MStarted = 10, MReady = 11, MGlink = 12, MChannel = 13,
};
QcomSmemPartition gPartM;
bool gPartMOk, gGlinkMStarted, gModemHandedOver;
QcomSmp2p gP2pM;
QcomGlink gGlinkM;
uint32_t gMSlave;
QcomRpmhResource gCx, gMss;
QcomRpmhResource gBcm[3];  // NM-R72 c4: CE0, MC0, SH0 (crypto_ddr: MASTER_CRYPTO -> EBI1)
bool gBcmFound, gBcmOn;
// NM-R72 c2: MODEM start N F, F bits: 1 Linux order (dtb init + load before load_state/votes), 2 no DSM assign, 4 no dtb image,
// 8 metadata below 4 GiB, 16 PAS shutdown of both ids first. Every secure call's full x0/x1 goes to native_modem_scm.
// c4: 64 crypto BCM (CE0/MC0/SH0) at maximum from before the first INIT until after the modem's AUTH_AND_RESET (downstream
// scm_pas_enable_bw); 128 SHM bridge enable (svc 0xc cmd 0x1c) before the first INIT; 256 control first: PAS IS_SUPPORTED(1) and
// a CDSP (18) INIT_IMAGE then SHUTDOWN, same SCM path, the running ADSP left alone. c6: 512 no host services (ModemHlos.inc); c7: 1024 c6 behaviour (no lookup replies, tftp ERROR).
// c8: 2048 no ruleset RAM file, 4096 no DHMS/SSREQ.
uint32_t gMFlags;
bool gAssigned;
}  // namespace
extern "C" {char native_modem_scm[400];}
// NM-R72 c6: modem host services (ModemHlos.inc)
extern "C" {volatile int32_t native_modem_hlos[64]; char native_modem_hlos_text[480]; char native_modem_hlos_srv[200]; char native_modem_hlos_lk[400];
            char native_modem_hlos_tf[2048];}
extern "C" {volatile int32_t native_modem_ipa[28]; char native_modem_ipa_text[640];}
extern "C" {char native_modem_qmi[3800];}  // NM-R72 c14: parsed QMI responses (c23: 2560 -> 3800)
extern "C" {volatile int32_t native_modem_r11[32]; char native_modem_r11_req[896]; char native_modem_r11_mlog[2304];  // NM-R72 c11
            char native_modem_r11_mlast[560];}  // NM-R72 c9: IPA stub (ModemHlos.inc)  // c8: lk also holds DHMS/SSREQ notes; tf = every tftp request in full (MODEM tf)
namespace {
void mlog(const char *tag) {
    const size_t at = strnlen(native_modem_scm, sizeof native_modem_scm);
    if (at < sizeof native_modem_scm - 1) snprintf(native_modem_scm + at, sizeof native_modem_scm - at, "%s=%llx/%llx ", tag,
                                                  (unsigned long long)gLastScm.x0, (unsigned long long)gLastScm.x1);
}

void mlogv(const char *tag, long long value) {
    const size_t at = strnlen(native_modem_scm, sizeof native_modem_scm);
    if (at < sizeof native_modem_scm - 1) snprintf(native_modem_scm + at, sizeof native_modem_scm - at, "%s=%lld ", tag, value);
}
void mlogx(const char *tag, unsigned long long value) {
    const size_t at = strnlen(native_modem_scm, sizeof native_modem_scm);
    if (at < sizeof native_modem_scm - 1) snprintf(native_modem_scm + at, sizeof native_modem_scm - at, "%s=%llx ", tag, value);
}
// c5: SHUTDOWN answers 0xffcfffb8 while TrustZone still decrypts the image (Linux qcom_pas_shutdown_poll_decrypt, nx789j):
// asked again every 100 ms, up to 50 times. Logs the last answer and the number of retries.
void pasShutdown(uint32_t pas, const char *tag) {
    unsigned n = 0;
    for (;; ++n) {
        scm(QCOM_SCM_PAS_SHUTDOWN, qcom_scm_args(1, 0, 0, 0), pas, 0, 0);
        if ((uint32_t)gLastScm.x0 != 0xffcfffb8u || n >= 49) break;
        IOSleep(100);
    }
    mlog(tag);
    if (n) mlogv("n", n);
}
void mfail(int step, int error) {native_modem_stats[1] = error; native_modem_stats[0] = -step;}
bool mstep(int value) {native_modem_stats[0] = value; return value < pdx_modem_limit;}  // false: stop here (MODEM start N)
void mnote(const char *prefix, const char *text) {
    size_t at = 0;
    for (; prefix[at] && at < sizeof native_modem_text - 1; ++at) native_modem_text[at] = prefix[at];
    for (size_t i = 0; text[i] && at < sizeof native_modem_text - 1; ++i) native_modem_text[at++] = text[i];
    native_modem_text[at] = 0;
}
// Count only completed local MMIO+DSB operations. No remote receipt implied.
static unsigned mKickComplete;
void kickMGlink(void *) {
    lossNote(lossKick);
    ring(kIpccMpss, QCOM_IPCC_SIGNAL_GLINK_QMP);
    __atomic_fetch_add(&mKickComplete,1u,__ATOMIC_RELEASE);
}
void kickMSmp2p() {ring(kIpccMpss, QCOM_IPCC_SIGNAL_SMP2P);}
int allocItemM(uint16_t id, uint32_t size) {
    if (!lockSmem()) return -16;
    const int rc = qcom_smem_alloc(&gSmem, &gPartM, id, size);
    unlockSmem();
    return rc == QcomSmemExists ? 0 : rc;
}
volatile uint8_t *itemM(uint16_t id, uint32_t *size) {
    uint32_t at = 0, bytes = 0;
    if (!gPartMOk || qcom_smem_find(&gSmem, &gPartM, id, &at, &bytes)) return nullptr;
    if (size) *size = bytes;
    return gSmemW.va + at;
}
#include "PdxEvidence79.h"
static Evidence79 ev79;
static void sample79();
static void freeze79(unsigned,int);
static void readCrashReasonM() {
    ev79.reason=0;
    QcomSmemPartition global;
    uint32_t at = 0, size = 0;
    if (qcom_smem_partition(&gSmem, QCOM_SMEM_HOST_GLOBAL, QCOM_SMEM_HOST_GLOBAL, &global) ||
        qcom_smem_find(&gSmem, &global, kMItemCrash, &at, &size) || !size)
        return;
    char text[120];
    size_t n = 0;
    for (; n < sizeof text - 1 && n < size; ++n) {const char c = (char)gSmemW.va[at + n]; if (!c) break; text[n] = c >= 32 && c < 127 ? c : '.';}
    text[n] = 0;
    if(n){
        ev79.classify(text,n);
        // Keep the firmware assert text (file.c:line:expr). Mask any run of
        // >=8 hex/decimal chars containing a digit so IMEI/IMSI/ICCID/EID
        // (decimal or BCD-in-hex) never reach the log.
        for (size_t i = 0; i < n;) {
            size_t j = i; bool digit = false;
            while (j < n && ((text[j] >= '0' && text[j] <= '9') || (text[j] >= 'a' && text[j] <= 'f') || (text[j] >= 'A' && text[j] <= 'F'))) {
                if (text[j] <= '9') digit = true;
                ++j;
            }
            if (j - i >= 8 && digit) for (size_t k = i; k < j; ++k) text[k] = '*';
            i = j > i ? j : i + 1;
        }
        mnote("crash: ",text);
        bzero(text,sizeof text);
    }
}
// The modem's slave-kernel bits as they stand (-1: no inbound item yet).
int32_t peekSlaveM() {
    volatile uint8_t *in = itemM(kMItemIn, nullptr);
    if (!in) return -1;
    QcomSmp2p view = {};
    view.in = reinterpret_cast<volatile uint32_t *>(in);
    view.local_pid = 0; view.remote_pid = kModemPid;
    const int index = qcom_smp2p_check_in(view.in, 0, kModemPid) ? -1 : qcom_smp2p_find_in(&view, "slave-kernel");
    return index >= 0 ? (int32_t)qcom_smp2p_in_value(&view, index) : -1;
}
int rpmhUpM() {
    if (gSonyRpmhUp) return 0;
    const sony_rpmh_io io = {const_cast<uint8_t *>(gRsc.va), rpmhRd, rpmhWr, rpmhDelay, nullptr};
    const int rc = sony_rpmh_init(&gSonyRpmh, &io, (uint32_t)kRscTcs, 2, 0x7u);
    if (!rc) gSonyRpmhUp = true;
    return rc;
}
int voteMRaw(uint32_t cx, uint32_t mss) {
    if (const int e = rpmhUpM()) return e;
    uint32_t value = cx;
    int rc = sony_rpmh_transfer(&gSonyRpmh, gCx.address, true, &value);
    value = mss;
    if (!rc) rc = sony_rpmh_transfer(&gSonyRpmh, gMss.address, true, &value);
    native_modem_stats[15] = (int32_t)(cx | mss << 8 | (rc ? 1u << 15 : 0));
    return rc;
}

// NM-R72 c4: the crypto path to DDR as icc_set_bw(crypto_ddr, UINT_MAX, UINT_MAX) leaves it: each BCM at the largest vote
// (BCM_TCS_CMD commit|valid, x = y = 0x3fff); off is commit with valid clear. Active set only, through the same TCS as the rails.
int voteM(uint32_t cx,uint32_t mss){
    int rc=voteMRaw(cx,mss);lossCx=cx;lossMss=mss;lossVoteRC=rc;lossNote(lossVote);return rc;
}
int bcmVoteRaw(bool on) {
    if (!gBcmFound) {
        struct CmdDbCopy {uint8_t *bytes = static_cast<uint8_t *>(IOMallocData(kCmdDbSize)); ~CmdDbCopy() {if (bytes) IOFreeData(bytes, kCmdDbSize);}} copy;
        static const char *const names[3] = {"CE0", "MC0", "SH0"};
        if (!copy.bytes || !readCmdDb(copy.bytes)) return -2;
        for (unsigned i = 0; i < 3; ++i)
            if (qcom_cmd_db_find(copy.bytes, kCmdDbSize, names[i], &gBcm[i])) return -3 - (int)i;
        gBcmFound = true;
    }
    if (const int e = rpmhUpM()) return e;
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t value = on ? (1u << 30 | 1u << 29 | 0x3fffu << 14 | 0x3fffu) : 1u << 30;
        if (const int e = sony_rpmh_transfer(&gSonyRpmh, gBcm[i].address, true, &value)) return e;
    }
    return 0;
}
int bcmVote(bool on){
    int rc=bcmVoteRaw(on);lossBcmOn=on;lossBcmRC=rc;lossNote(lossBcm);return rc;
}
void bcmOff() {if (gBcmOn) {mlogv("bcm0", bcmVote(false)); gBcmOn = false;}}

// qcom_scm_assign_mem: one region from HLOS to MSS_MSA (read-write). Seven arguments: the first three in x2..x4, the other four in a
// buffer whose address goes in x5. All tables in one physically contiguous page, each at a 64-byte boundary.
int assignDsm() {
    IOBufferMemoryDescriptor *buf = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
        (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous, 0x1000, 0xfffffffffffff000ull);
    if (!buf || buf->prepare() != kIOReturnSuccess) {if (buf) buf->release(); return -12;}
    uint8_t *va = static_cast<uint8_t *>(buf->getBytesNoCopy());
    bzero(va, 0x1000);
    const uint64_t pa = buf->getPhysicalSegment(0, nullptr, kIOMemoryMapperNone);
    reinterpret_cast<uint32_t *>(va)[0] = 3;                                  // source VMIDs: HLOS
    reinterpret_cast<uint64_t *>(va + 64)[0] = kDsmBase;                      // the region
    reinterpret_cast<uint64_t *>(va + 64)[1] = kDsmSize;
    reinterpret_cast<uint32_t *>(va + 128)[0] = 15;                           // destination: MSS_MSA
    reinterpret_cast<uint32_t *>(va + 128)[1] = 6;                            //   read | write
    uint64_t *ext = reinterpret_cast<uint64_t *>(va + 192);
    ext[0] = 4; ext[1] = pa + 128; ext[2] = 24; ext[3] = 0;                   // src size, dest, dest size, spare
    cleanToPoc(va, 0x1000);
    const uint32_t arginfo = 7u | 1u << 4 | 0u << 6 | 1u << 8 | 0u << 10 | 1u << 12;  // RO VAL RO VAL RO VAL VAL
    const ScmResult r = scmSvc(0x0c, 0x16, arginfo, pa + 64, 16, pa, pa + 192);
    mlog("asg");
    native_modem_stats[13] = (int32_t)r.x0;
    native_modem_stats[14] = (int32_t)r.x1;
    buf->complete();
    buf->release();
    return scmOk(r) ? 0 : -3;
}

#if PDX_DEV_DIAG
#include "ModemDepth.inc"
#else
#define depthNote(reason, txn) ((void)0)
#endif
#include "ModemHlos.inc"
#if PDX_DEV_DIAG
#include "ModemLossRead.inc"
#endif

// c56. Dedicated DSP event. No packet submission, QMI pump, FIFO write or retry timer.
// State 0 unused, 1 requested, 2 executing, 3 notified, 4 refused, 5 cancelled.
static unsigned bell56State,bell56Reject,bell56Txn;
static unsigned bell56Check(){
    if(!__atomic_load_n(&gGlinkMStarted,__ATOMIC_ACQUIRE) || !gIpcUp || !gIpc ||
       !gIpc->up || gGlinkM.broken || gGlinkM.kick_pending || (gMSlave&kFatal) || !(gMSlave&kReady))return 1;
    if(gQmiCur>=0 || gQmiMask || gProvPhase || gTxCount || lossCredit.owed ||
       cellTimeout!=2 || !gQmiTxn || gQmiTxn!=cellLastTxn || gQmiTxn!=cellLastTx ||
       gQmiTxn!=cellWireTxn || gQmiTxn!=bell56Txn)return 2;
    const auto &f=gGlinkM.tx;
    unsigned t=*f.tail,h=*f.head;
    if(!f.data || f.length!=kGlinkFifo || t>=f.length || h>=f.length || ((t|h)&7) ||
       (t+56)%f.length!=h || *gGlinkM.rx.head!=*gGlinkM.rx.tail)return 3;
    uint8_t b[56];
    for(unsigned i=0;i<56;i++)b[i]=f.data[(t+i)%f.length];
    if(g16(b)!=QCOM_GLINK_TX_DATA || g16(b+2)!=gIpc->lcid || g32(b+8)!=40 || g32(b+12) ||
       g32(b+16)!=1 || g32(b+20)!=QData || g32(b+24)!=kLocalNode || g32(b+28)!=kPortQc ||
       g32(b+32) || g32(b+36)!=7 || g32(b+40)!=gQmiNode || g32(b+44)!=gQmiPort ||
       b[48] || g16(b+49)!=bell56Txn || g16(b+51)!=0x2d || g16(b+53) || kQ[1].svc!=2)return 4;
    bool busy=false;
    for(const auto &v:gIpc->remote)if(v.valid && v.busy && v.id==g32(b+4))busy=true;
    if(!busy)return 5;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return (*f.head==h && *f.tail==t && *gGlinkM.rx.head==*gGlinkM.rx.tail)?0:6;
}
static void serviceBell56(){
    unsigned expected=1;
    if(!__atomic_compare_exchange_n(&bell56State,&expected,2u,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return;
    depthNote(6,bell56Txn);
    bell56Reject=bell56Check();
    if(!bell56Reject){
        kickMGlink(nullptr);
        depthNote(7,bell56Txn);
    }
    __atomic_store_n(&bell56State,bell56Reject?4u:3u,__ATOMIC_RELEASE);
}
static unsigned bell56Command(char *out,unsigned size){
    if(__atomic_load_n(&bell56State,__ATOMIC_ACQUIRE))return snprintf(out,size,"bell56 already used\n");
    // Serialized by cellOwner.
    bell56Txn=cellLastTxn;
    __atomic_store_n(&bell56State,1u,__ATOMIC_RELEASE);
    wake(kEvBell56);
    for(unsigned i=0;i<100 && __atomic_load_n(&bell56State,__ATOMIC_ACQUIRE)<3;i++)IOSleep(5);
    unsigned expected=1;
    __atomic_compare_exchange_n(&bell56State,&expected,5u,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
    unsigned state=__atomic_load_n(&bell56State,__ATOMIC_ACQUIRE);
    return snprintf(out,size,"bell56 state=%u reject=%u txn=%u completed=%u\n",state,
        state==4?bell56Reject:0u,bell56Txn,__atomic_load_n(&mKickComplete,__ATOMIC_ACQUIRE));
}
// end c56

void serviceModem(uint32_t bits) {
    if (gP2pM.out) {
        if (!gP2pM.in) if (volatile uint8_t *in = itemM(kMItemIn, nullptr)) gP2pM.in = reinterpret_cast<volatile uint32_t *>(in);
        if (gP2pM.in) {
            uint32_t value = 0, changed = 0;
            if (qcom_smp2p_service(&gP2pM, "slave-kernel", &value, &changed)) kickMSmp2p();
            if(changed){lossLastChanged=changed;lossNote(lossChanged);}
            if ((value & kReady) && !(gMSlave & kReady)) expFreeze();  // c121: latch before publishing READY
            gMSlave = value;
            native_modem_stats[3] = (int32_t)value;
            if ((changed & value & kFatal) && ev79.claim()) {
                unsigned at=dMs(0);int ipa=ipaMs();
                native_modem_ipa[IFatalMs]=ipa?ipa:-1;
                readCrashReasonM();
                freeze79(at,ipa);
            }
            if ((value & kHandover) && !gModemHandedOver) {gModemHandedOver = true; voteM(0, 0);}
            if (gP2pIpa >= 0) ipaSmp2p();  // c9
        }
    }
    if (gGlinkMStarted && (bits & kEvMGlink)) {
        if (!gGlinkM.rx.data) {
            uint32_t size = 0;
            if (volatile uint8_t *rx = itemM(kItemGlinkRx, &size)) qcom_glink_set_rx(&gGlinkM, rx, size);
        }
        lossNote(lossPoll);Ga5Trace::put(ga5.pollAt,lossClock());
        qcom_glink_poll_modem(&gGlinkM,&lossCredit);
        hlosService();
#if PDX_DEV_DIAG
        lossSample();
#endif
        native_modem_stats[9] = (int32_t)gGlinkM.rx_messages;
        native_modem_stats[10] = (int32_t)gGlinkM.tx_messages;
        native_modem_stats[11] = (int32_t)(gGlinkM.version_agreed | gGlinkM.broken << 1);
        native_modem_stats[12] = (int32_t)gGlinkM.unknown_opens;
        if (gGlinkM.unknown_opens && strncmp(native_modem_text, "crash: ", 7)) mnote("open: ", gGlinkM.unknown_names);
        if (gGlinkM.version_agreed && native_modem_stats[0] == MReady) native_modem_stats[0] = MGlink;
    }
}

void modemStart() {
#if PDX_DEV_DIAG
    // Read-only GICD view for SPI 264. Same mapping attributes as ArmCpu.
    if(!depthGic.map)mapWindow(depthGic,0x17100000,0x1000);
    if(!lossLog)lossLog=static_cast<char *>(IOMallocData(lossCapacity));
#endif
    Image &dtb = gMdtbImage, &mdm = gModemImage;
    const uint32_t f = gMFlags;
    int rc = 0;
    native_modem_scm[0] = 0;
    native_modem_text[0] = 0;
    native_modem_stats[1] = 0;
    ipaReset();  // c9
    gMetaMask = 0xfffffffffffff000ull;
    gMetaLow = (f & 8) != 0;  // c5: 8 = metadata staged in low DRAM (was: a <4 GiB mask, which the kernel's pages never meet)
    sheng_fw_select((f & 32) ? 1 : -1);  // 32: firmware from modem_b
    auto bail = [&](int st, int e) {mfail(st, e); release(dtb); release(mdm); bcmOff();};
    auto stop = [&]() {release(dtb); release(mdm); bcmOff();};
    gPartMOk = !qcom_smem_partition(&gSmem, QCOM_SMEM_HOST_APPS, kModemPid, &gPartM);
    if (!gPartMOk) {mfail(MSurveyed, -2); return;}
    native_modem_stats[3] = peekSlaveM();
    if (native_modem_stats[3] > 0) {mfail(MSurveyed, -114); return;}  // running already: left alone
    if (f & 16) {
        pasShutdown(kPasModem, "sdM");
        pasShutdown(kPasMdtb, "sdD");
    }
    if (!mstep(MSurveyed)) return;

    if (!(f & 4) && (rc = openImage(dtb, "modem:modem_dtb"))) {mnote("fw: ", "modem_dtb"); bail(MFirmware, rc); return;}
    if ((rc = openImage(mdm, "modem:modem"))) {mnote("fw: ", "modem"); bail(MFirmware, rc); return;}
    native_modem_stats[5] = (int32_t)(qcom_mdt_span(&mdm.mdt) >> 10);
    native_modem_stats[6] = (int32_t)(mdm.size >> 10);
    native_modem_stats[7] = (int32_t)(dtb.size >> 10);
    if (qcom_mdt_span(&mdm.mdt) > kModemSize || (!(f & 4) && qcom_mdt_span(&dtb.mdt) > kMdtbSize)) {bail(MFirmware, -27); return;}
    if (!mstep(MFirmware)) {stop(); return;}

    if ((rc = allocItemM(kMItemOut, QCOM_SMP2P_ITEM_BYTES))) {bail(MSmp2p, rc); return;}
    if (!gP2pM.out) {
        qcom_smp2p_init_out(&gP2pM, reinterpret_cast<volatile uint32_t *>(itemM(kMItemOut, nullptr)), 0, kModemPid);
        qcom_smp2p_add_entry(&gP2pM, "master-kernel");
        if (!(f & 65536)) {gP2pIpa = qcom_smp2p_add_entry(&gP2pM, "ipa"); if (gP2pIpa >= 0) istep(8);}  // c9
    }
    if (!mstep(MSmp2p)) {stop(); return;}
    wr(gIpcc, QCOM_IPCC_RECV_ENABLE, qcom_ipcc_id(kIpccMpss, QCOM_IPCC_SIGNAL_SMP2P));
    wr(gIpcc, QCOM_IPCC_RECV_ENABLE, qcom_ipcc_id(kIpccMpss, QCOM_IPCC_SIGNAL_GLINK_QMP));
    kickMSmp2p();
    if (!mstep(MDoorbells)) {stop(); return;}

    if (f & 256) {  // control: is the same SCM path accepted for another, idle peripheral (CDSP), before any modem INIT?
        scm(QCOM_SCM_PAS_IS_SUPPORTED, qcom_scm_args(1, 0, 0, 0), kPasAdsp, 0, 0); mlog("s1");
        Image &c = gCdspImage;
        int e = openImage(c, "modem:cdsp");
        if (e) mlogv("cF", e);
        else {
            e = authenticateHeader(c, kPasCdsp, 0, false, false);
            mlog("cI"); mlogv("cE", e); mlogx("cP", gMetaPhys);
            scm(QCOM_SCM_PAS_SHUTDOWN, qcom_scm_args(1, 0, 0, 0), kPasCdsp, 0, 0); mlog("cS");
        }
        release(c);
    }
    if (f & 64) {
        const int e = bcmVote(true);
        mlogv("bcm", e);
        if (!e) gBcmOn = true;
        else bcmVote(false);
    }
    if (f & 128) {scmSvc(0xc, 0x1c, 0, 0, 0, 0, 0); mlog("sb");}

    bool dtbLoaded = false;
    auto loadDtb = [&]() -> int {
        int e = authenticateHeader(dtb, kPasMdtb, kMdtbBase);
        mlog("dI"); mlogx("dP", gMetaPhys);
        if (!e) e = loadSegments(dtb, kMdtbBase, kMdtbSize);
        if (!e) dtbLoaded = true;
        return e;
    };
    if (!(f & 4) && (f & 1) && (rc = loadDtb())) {bail(MDtb, rc); return;}

    if (gQmp.state != QcomQmpOpen) {bail(MLoadState, gQmp.state); return;}
    qcom_qmp_send(&gQmp, "{class: image, res: load_state, name: modem, val: on}");
    if (!waitUntil(1000, [] {return qcom_qmp_step(&gQmp) == QcomQmpOpen;})) {qcom_qmp_abandon(&gQmp); bail(MLoadState, -60); return;}
    if (!mstep(MLoadState)) {stop(); return;}

    {
        struct CmdDbCopy {uint8_t *bytes = static_cast<uint8_t *>(IOMallocData(kCmdDbSize)); ~CmdDbCopy() {if (bytes) IOFreeData(bytes, kCmdDbSize);}} copy;
        uint32_t cx = 0, mss = 0;
        if (!copy.bytes || !readCmdDb(copy.bytes) || qcom_cmd_db_find(copy.bytes, kCmdDbSize, "cx.lvl", &gCx) ||
            qcom_cmd_db_find(copy.bytes, kCmdDbSize, "mss.lvl", &gMss) || qcom_rpmh_level_index(&gCx, 0xffffffffu, &cx) ||
            qcom_rpmh_level_index(&gMss, 0xffffffffu, &mss)) {
            bail(MRails, -2); return;
        }
        if ((rc = voteM(cx, mss))) {bail(MRails, rc); return;}
    }
    if (!mstep(MRails)) {stop(); return;}

    ipaPrepare();  // c9: IPA power, SHARED_MEM_SIZE, ipa_fws (flags 8192/16384/32768)
    if (!(f & 512)) hlosPrepare();  // c6: 512 = no host services (c5 behaviour)
    if (!(f & 2) && !gAssigned) {
        if ((rc = assignDsm())) {bail(MAssigned, rc); voteM(0, 0); return;}
        gAssigned = true;
    }
    if (!mstep(MAssigned)) {stop(); return;}

    if (!(f & 4)) {
        if (!dtbLoaded && (rc = loadDtb())) {bail(MDtb, rc); voteM(0, 0); return;}
        const bool ok = scmOk(scm(QCOM_SCM_PAS_AUTH_AND_RESET, qcom_scm_args(1, 0, 0, 0), kPasMdtb, 0, 0));
        mlog("dR");
        if (!ok) {bail(MDtb, -3); voteM(0, 0); return;}
    }
    if (!mstep(MDtb)) {stop(); return;}
    rc = authenticateHeader(mdm, kPasModem, kModemBase);
    mlog("mI"); mlogx("mP", gMetaPhys);
    if (!rc) rc = loadSegments(mdm, kModemBase, kModemSize);
    if (rc) {
        bail(MLoaded, rc);
        if (rc != -1 && gMetaPhys) pasShutdown(kPasModem, "sdM2");  // INIT_IMAGE was taken: TrustZone holds the modem's state
        pasShutdown(kPasMdtb, "sdD2");
        voteM(0, 0);
        return;
    }
    if (!mstep(MLoaded)) {stop(); return;}
    const uint64_t began = mach_absolute_time();
    const bool reset = scmOk(scm(QCOM_SCM_PAS_AUTH_AND_RESET, qcom_scm_args(1, 0, 0, 0), kPasModem, 0, 0));
    mlog("mR");
    bcmOff();
    if (!reset) {bail(MStarted, -3); scm(QCOM_SCM_PAS_SHUTDOWN, qcom_scm_args(1, 0, 0, 0), kPasMdtb, 0, 0); voteM(0, 0); return;}
    mstep(MStarted);
    const bool ready = waitUntil(20000, [] {return (gMSlave & (kReady | kFatal)) != 0;});
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time() - began, &ns);
    native_modem_stats[8] = (int32_t)(ns / 1000000);
    if (ready) {gReadyAt = mach_absolute_time();Ga5Trace::put(ga5.ready,lossClock());}
    release(dtb);
    release(mdm);
    if (!ready || (gMSlave & kFatal)) {
        readCrashReasonM();
        mfail(MReady, ready ? -5 : -60);
        return;  // left as it is (no shutdown): its state and crash reason stay readable
    }
    mstep(MReady);

    rc = allocItemM(kItemGlinkDesc, 32);
    if (!rc) rc = allocItemM(kItemGlinkTx, kGlinkFifo);
    uint32_t size = 0;
    volatile uint8_t *desc = itemM(kItemGlinkDesc, nullptr), *txf = itemM(kItemGlinkTx, &size);
    if (rc || !desc || !txf) {mfail(MGlink, rc ? rc : -2); return;}
    volatile uint32_t *d = reinterpret_cast<volatile uint32_t *>(desc);
    const QcomGlinkFifo tx = {&d[1], &d[0], txf, size}, rx = {&d[3], &d[2], nullptr, 0};
    qcom_glink_init(&gGlinkM, tx, rx, kickMGlink, nullptr);
    expLink(gGlinkM);
    if (!(gMFlags & 512)) gIpc = qcom_glink_channel(&gGlinkM, "IPCRTR", kIpcIntent, kIpcIntents, gIpcStore, &kIpcClient, nullptr, 0);
    Ga5Trace::put(ga5.glink,lossClock());
    __atomic_store_n(&gGlinkMStarted,true,__ATOMIC_RELEASE);
    depthNote(1,0);
    serviceModem(kEvMGlink);
}

// Read-only survey (USB thread): secure-world support, SMEM, crash reason, the RPMh resources and the firmware's layout.
int modemSurvey(char *out, unsigned size) {
    if (!gSmemW.va) return snprintf(out, size, "MODEM smem not mapped (adsp thread not up)\n");
    int n = 0;
    static const uint32_t pas[4] = {kPasAdsp, kPasModem, kPasMdtb, kPasCdsp};
    for (unsigned i = 0; i < 4; ++i) {  // c4: raw x0..x3 (Linux reads x1 as "supported")
        const ScmResult r = scm(QCOM_SCM_PAS_IS_SUPPORTED, qcom_scm_args(1, 0, 0, 0), pas[i], 0, 0);
        n += snprintf(out + n, size - n, "pas %u: %llx %llx %llx %llx\n", pas[i], (unsigned long long)r.x0, (unsigned long long)r.x1,
                      (unsigned long long)r.x2, (unsigned long long)r.x3);
    }
    static const uint32_t fns[3] = {0x02000201u, 0x02000207u, 0x02000c1cu};  // PIL INIT, PIL IS_SUPPORTED, MP SHM_BRIDGE_ENABLE
    for (unsigned i = 0; i < 3; ++i) {  // SVC_INFO IS_CALL_AVAIL (svc 6 cmd 1)
        const ScmResult r = scmSvc(6, 1, qcom_scm_args(1, 0, 0, 0), fns[i], 0, 0, 0);
        n += snprintf(out + n, size - n, "avail %08x: %llx %llx %llx %llx\n", fns[i], (unsigned long long)r.x0, (unsigned long long)r.x1,
                      (unsigned long long)r.x2, (unsigned long long)r.x3);
    }
    QcomSmemPartition part;
    const bool ok = !qcom_smem_partition(&gSmem, QCOM_SMEM_HOST_APPS, kModemPid, &part);
    int bits = ok ? 1 << 8 : 0;
    if (ok) {
        const uint16_t ids[5] = {kMItemIn, kMItemOut, kItemGlinkDesc, kItemGlinkTx, kItemGlinkRx};
        for (unsigned i = 0; i < 5; ++i) {uint32_t at = 0, sz = 0; if (!qcom_smem_find(&gSmem, &part, ids[i], &at, &sz)) bits |= 1 << i;}
        if (!gPartMOk) {gPartM = part; gPartMOk = true;}
    }
    n += snprintf(out + n, size - n, "smem apps-modem=%d items=%x slave=%d\n", ok, bits, (int)peekSlaveM());
    {
        char save[sizeof native_modem_text];
        memcpy(save, native_modem_text, sizeof save);
        native_modem_text[0] = 0;
        readCrashReasonM();
        n += snprintf(out + n, size - n, "crash421: %s\n", native_modem_text[0] ? native_modem_text : "(none)");
        memcpy(native_modem_text, save, sizeof save);
    }
    uint8_t *db = static_cast<uint8_t *>(IOMallocData(kCmdDbSize));
    if (db && readCmdDb(db)) {
        QcomRpmhResource cx = {}, mss = {};
        uint32_t ci = 0, mi = 0;
        const int rc1 = qcom_cmd_db_find(db, kCmdDbSize, "cx.lvl", &cx), rc2 = qcom_cmd_db_find(db, kCmdDbSize, "mss.lvl", &mss);
        const int rc3 = rc1 ? -9 : qcom_rpmh_level_index(&cx, 0xffffffffu, &ci), rc4 = rc2 ? -9 : qcom_rpmh_level_index(&mss, 0xffffffffu, &mi);
        n += snprintf(out + n, size - n, "cmddb cx=%d@%x max=%u/%d mss=%d@%x max=%u/%d\n", rc1, cx.address, ci, rc3, rc2, mss.address, mi, rc4);
    }
    if (db) IOFreeData(db, kCmdDbSize);
    static const char *const names[2] = {"modem:modem_dtb", "modem:modem"};
    for (unsigned k = 0; k < 2; ++k) {
        Image &im = k ? gModemImage : gMdtbImage;
        const int rc = openImage(im, names[k]);
        if (rc) {n += snprintf(out + n, size - n, "fw %s rc=%d\n", names[k], rc); release(im); continue;}
        const uint64_t base = k ? kModemBase : kMdtbBase, room = k ? kModemSize : kMdtbSize;
        unsigned loads = 0, bad = 0;
        uint64_t end = 0;
        for (unsigned i = 0; i < im.mdt.count; ++i) {
            const QcomMdtSegment &s = im.mdt.segment[i];
            uint64_t at = 0;
            if (!s.load) continue;
            ++loads;
            if (qcom_mdt_place(&im.mdt, i, base, room, &at)) ++bad;
            else if (at + s.memory_size > end) end = at + s.memory_size;
        }
        n += snprintf(out + n, size - n, "fw %s size=%llu segs=%u loads=%u bad=%u min=%llx max=%llx reloc=%d span=%llx end=%llx meta=%llx\n",
                      names[k], (unsigned long long)im.size, im.mdt.count, loads, bad, (unsigned long long)im.mdt.min_address,
                      (unsigned long long)im.mdt.max_address, (int)im.mdt.relocatable, (unsigned long long)qcom_mdt_span(&im.mdt),
                      (unsigned long long)end, (unsigned long long)qcom_mdt_metadata_size(&im.mdt));
        release(im);
    }
    return n;
}
}  // namespace

extern "C" ShengAdspChannel *sheng_adsp_channel(const char *name, uint32_t intent_size, uint32_t intent_count, int initiator,
                                                const ShengAdspClient *client, void *context) {
    if (!gClientLock || !name || !client || !intent_size || !intent_count || intent_count > QCOM_GLINK_MAX_LOCAL_INTENTS) return nullptr;
    uint8_t *storage = static_cast<uint8_t *>(IOMallocData((vm_size_t)intent_size * intent_count));
    Message *queue = static_cast<Message *>(IOMallocData(sizeof(Message) * kQueue));
    IOLockLock(gClientLock);
    ShengAdspChannel *c = gClientCount < kClients && storage && queue ? &gClients[gClientCount] : nullptr;
    if (c) {
        bzero(c, sizeof *c);
        strlcpy(c->name, name, sizeof c->name);
        c->intent_size = intent_size; c->intent_count = intent_count; c->initiator = initiator;
        c->client = *client; c->context = context; c->storage = storage; c->queue = queue;
        __atomic_store_n(&gClientCount, gClientCount + 1, __ATOMIC_RELEASE);
    }
    IOLockUnlock(gClientLock);
    if (!c) {
        if (storage) IOFreeData(storage, (vm_size_t)intent_size * intent_count);
        if (queue) IOFreeData(queue, sizeof(Message) * kQueue);
        return nullptr;
    }
    wake(kEvSend);
    return c;
}

extern "C" int sheng_adsp_send(ShengAdspChannel *c, const void *data, uint32_t length) {
    if (!c || !data || !length) return -2;
    if (length > SHENG_ADSP_MAX_MESSAGE) return -1;
    IOLockLock(gClientLock);
    if (c->count == kQueue) {IOLockUnlock(gClientLock); return -1;}
    Message &m = c->queue[(c->head + c->count) % kQueue];
    memcpy(m.data, data, length);
    m.length = length;
    c->count++;
    IOLockUnlock(gClientLock);
    wake(kEvSend);
    return 0;
}

// PDX234: started on request (USB "BATT 1" surveys and writes nothing, "BATT 2" starts the DSP); one start per boot.
extern "C" int pdx_adsp_start(unsigned mode) {
    static volatile uint32_t surveyed, started;
    if (mode < 1 || mode > 2) return -22;
    if (__atomic_exchange_n(mode == 2 ? &started : &surveyed, 1u, __ATOMIC_ACQ_REL)) return -16;
    if (!gClientLock) gClientLock = IOLockAlloc();
    gMode = mode;
    thread_t thread = nullptr;
    if (!gClientLock || kernel_thread_start(adspThread, nullptr, &thread) != KERN_SUCCESS) return -12;
    thread_deallocate(thread);
    return 0;
}

// NM-R38: read-only checks, before any DSP start. what 1: PAS IS_SUPPORTED for the DSP and its devicetree image (an SCM query,
// changes nothing). what 10..13: one uncached read of 4 words in one page (framebuffer control, devicetree region, DSP head,
// DSP tail). A read of a TZ/XPU-locked page may reset the phone: that reset is the answer.
extern "C" int pdx_adsp_readonly(unsigned what, char *out, unsigned size) {
    if (what == 1) {
        const ScmResult a = scm(QCOM_SCM_PAS_IS_SUPPORTED, qcom_scm_args(1, 0, 0, 0), kPasAdsp, 0, 0);
        const ScmResult d = scm(QCOM_SCM_PAS_IS_SUPPORTED, qcom_scm_args(1, 0, 0, 0), kPasDtb, 0, 0);
        return snprintf(out, size, "PAS adsp(%u) x0=%lld x1=%llx dtb(%u) x0=%lld x1=%llx\n", kPasAdsp, (long long)a.x0,
                        (unsigned long long)a.x1, kPasDtb, (long long)d.x0, (unsigned long long)d.x1);
    }
    if (what == 2) {  // NM-R40: the DSP image's segment table as placed (after the image is opened; nothing is written)
        const QcomMdtImage &m = gAdspImage.mdt;
        int n = snprintf(out, size, "SEGS n=%u%c", m.count, 10);
        for (unsigned i = 0; i < m.count && n > 0 && (unsigned)n < size; ++i) {
            const QcomMdtSegment &s = m.segment[i];
            uint64_t at = 0;
            if (!s.load) continue;
            const int bad = qcom_mdt_place(&m, i, kAdspBase, kAdspSize, &at);
            n += snprintf(out + n, size - n, "%u:%s%llx+%llx/%llx f%x%c", i, bad ? "!" : "", (unsigned long long)at,
                          (unsigned long long)s.file_size, (unsigned long long)s.memory_size, s.flags, 10);
        }
        return n;
    }
    static const uint64_t pages[4] = {0xb8000000ull, kDtbBase, kAdspBase, kAdspBase + kAdspSize - 0x1000};
    if (what < 10 || what > 13) return snprintf(out, size, "ERR readonly %u\n", what);
    const uint64_t pa = pages[what - 10];
    Window w = {};
    if (!mapWindow(w, pa, 0x1000)) return snprintf(out, size, "PEEK pa=%llx map failed\n", (unsigned long long)pa);
    const uint32_t v0 = rd(w, 0), v1 = rd(w, 4), v2 = rd(w, 8), v3 = rd(w, 12);
    unmap(w);
    return snprintf(out, size, "PEEK pa=%llx %08x %08x %08x %08x\n", (unsigned long long)pa, v0, v1, v2, v3);
}

// NM-R72: USB "MODEM [survey | start [N]]": survey reads only; start runs the modem bring-up on the DSP thread once per boot, up to
// stage N (default all). Every answer ends with the status lines.
static unsigned modemCommand(const char *args, char *out, unsigned size) {
    while (*args == ' ') ++args;
    static unsigned owner;
    if (__atomic_exchange_n(&owner,1u,__ATOMIC_ACQUIRE)) return snprintf(out,size,"MODEM busy\n");
    struct Unlock { ~Unlock(){ __atomic_store_n(&owner,0u,__ATOMIC_RELEASE); } } unlock;
    if (netMode && !strncmp(args,"wda",3)) return snprintf(out,size,"net locked\n");
    int n = 0;
    if (!strncmp(args, "survey", 6)) {
        if (gModemBusy) return snprintf(out, size, "MODEM busy\n");
        sheng_fw_select(args[6] == ' ' && args[7] == 'b' ? 1 : -1);
        n = modemSurvey(out, size);
    } else if (!strncmp(args, "cat ", 4) && (args[4] == 'a' || args[4] == 'b') && args[5] == ' ') {  // MODEM cat <a|b> <path>
        if (gModemBusy) return snprintf(out, size, "MODEM busy\n");
        return (unsigned)pdx_modem_cat(args[4] == 'b', args + 6, out, size);
    } else if (!strncmp(args, "tf", 2)) {  // NM-R72 c8: the full tftp request log and the DHMS/SSREQ notes, without the status lines
        n = snprintf(out, size, "htf: %s\nhlk: %s\nhipa: %s\n", native_modem_hlos_tf, native_modem_hlos_lk, native_modem_ipa_text);
        return (unsigned)n < size ? (unsigned)n : size - 1;
    } else if (!strncmp(args, "sq", 2)) {  // NM-R72 c11: Sony QMI requests + the modem's mlog text, without the status lines
        n = snprintf(out, size, "sreq:\n%smlog:\n%smlast: %s\n", native_modem_r11_req, native_modem_r11_mlog, native_modem_r11_mlast);
        return (unsigned)n < size ? (unsigned)n : size - 1;
    } else if (!strncmp(args, "e4", 2)) {  // NM-R72 c15: distinct e4 (MiscTA) requests
        return e4Text(out, size);
    } else if (!strncmp(args, "prov", 4)) {  // NM-R72 c15: UIM CHANGE_PROVISIONING_SESSION (needs the AID from a prior "MODEM qmi"), then card/serving/signal
        gQmiFresh = true;
        __atomic_store_n(&gProvPhase,1u,__ATOMIC_RELEASE);
        __atomic_fetch_or(&gQmiMask, 0x80u, __ATOMIC_ACQ_REL);
        for (int w = 0; w < 200; ++w) {
            wake(kEvMGlink);
            IOSleep(50);
            if (!gQmiMask && gQmiCur < 0 && !gProvPhase) break;
        }
        n = snprintf(out, size, "qmi prov phase=%u mask=%x cur=%d aid_len=%u slot=%u\n%s", gProvPhase, (unsigned)gQmiMask, gQmiCur, gUimAidLen, gUimSlot, native_modem_qmi);
        return (unsigned)n < size ? (unsigned)n : size - 1;
    } else if (!strncmp(args, "pdn", 3)) {  // NM-R72 c23: one segment per command (setup [5|9] | q | dial [p<N>] | data | stop); waits <= 15 s
        uint32_t agg = 5, prof = 0, ddsType = 1;
        if (ccAutoActive126()) {
            const char *q=args+3; while(*q==' ') ++q;
            if (strcmp(q,"stats") && strcmp(q,"alive")) return snprintf(out,size,"cc auto busy: MODEM cc auto 0 first\n");
        }
        if (netMode) {
            const char *q=args+3; while(*q==' ') ++q;
            if (ccBusy123() && strcmp(q,"stats") && strcmp(q,"alive")) return snprintf(out,size,"cc busy: MODEM cc disarm first\n");
            if (!strcmp(q,"stop")) {
                if (!netDown()) return snprintf(out,size,"net pending\n");
            } else if (strcmp(q,"stats") && strcmp(q,"alive") && (netSealed || gQmiHandle ||
                (strcmp(q,"setup 5s") && strcmp(q,"port") && strcmp(q,"dds 0") && strcmp(q,"data") && strcmp(q,"wda1") && strcmp(q,"dial p1"))))
                return snprintf(out,size,"net locked\n");
            if (gQmiMask || gQmiCur>=0) return snprintf(out,size,"busy\n");
        }
        uint32_t mask = qmiPdnMask(args + 3, agg, prof, ddsType);
        // STOP succeeded but its packet-status readback was delayed. Only re-query.
        if(netMode && (mask & (1u<<QStop)) && !gQmiHandle && nload(netStopPending)) mask=1u<<QPkt;
        if (!mask) return snprintf(out, size, "usage: MODEM pdn setup [5|9] | port | alive | q | dial [p1..p16] | data | stop | dds [0|1]\n");
        const char *note = "";
        if (gQmiMask || gQmiCur >= 0) note = "busy: a request is pending, nothing sent (MODEM qr later)\n";
        else if ((mask & 1u << QStop) && !gQmiHandle) note = "no packet data handle, nothing sent\n";
        else {
            if(mask & (1u<<QStop)) {
                if(netMode) nstore(netStopPending,1);
                c30.armed=false; c30.connected=false;
            }
            gQmiAgg = agg; gQmiProfile = prof; gQmiDdsType = ddsType;
            gQmiFresh = true;
            __atomic_fetch_or(&gQmiMask, mask, __ATOMIC_ACQ_REL);
            for (int w = 0; w < 300; ++w) {
                wake(kEvMGlink);
                IOSleep(50);
                if (!gQmiMask && gQmiCur < 0) break;
            }
            if (mask == 1u << QDdsSw) {  // c24: 5 s for the 0x4e / 0x50 indications, then read dsd.dds into the same text
                for (int w = 0; w < 100; ++w) {wake(kEvMGlink); IOSleep(50);}
                __atomic_fetch_or(&gQmiMask, 1u << QDds, __ATOMIC_ACQ_REL);
                for (int w = 0; w < 80; ++w) {
                    wake(kEvMGlink);
                    IOSleep(50);
                    if (!gQmiMask && gQmiCur < 0) break;
                }
            }
        }
        const volatile int32_t *k = native_modem_r11;
        if(netMode && (mask & (1u<<QPkt)) && !(mask & (1u<<QStart)) &&
           !gQmiMask && gQmiCur<0 && !gQmiHandle && !nload(netStopPending) && !netDown())
            note="worker pending\n";
        n = snprintf(out, size, "qmi pdn mask=%x cur=%d wds=%u wda=%u dpm=%u dsd=%u(%u:%u) sent=%d rx=%d to=%d ind=%d handle=%x\n%s%sipa:\n%s",
                     (unsigned)gQmiMask, gQmiCur, gQp[3].on, gQp[4].on, gQp[5].on, gQp[6].on, gQp[6].node, gQp[6].port,
                     (int)k[KQSent], (int)k[KQRx], (int)k[KQTo], (int)k[KQInd], gQmiHandle, note, native_modem_qmi, gIpaReply);
        return (unsigned)n < size ? (unsigned)n : size - 1;
    } else if (!strncmp(args, "wda", 3)) {  // NM-R72 c21: only WDA SET_DATA_FORMAT (no DPM, no WDS start); waits <= 15 s
        gQmiFresh = true;
        gQmiAgg = 5;
        __atomic_fetch_or(&gQmiMask, 1u << QWda, __ATOMIC_ACQ_REL);
        for (int w = 0; w < 300; ++w) {
            wake(kEvMGlink);
            IOSleep(50);
            if (!gQmiMask && gQmiCur < 0) break;
        }
        n = snprintf(out, size, "qmi wda mask=%x cur=%d\n%sipa:\n%s", (unsigned)gQmiMask, gQmiCur, native_modem_qmi, gIpaReply);
        return (unsigned)n < size ? (unsigned)n : size - 1;
    } else if (!strncmp(args, "data", 4) || !strncmp(args, "ping", 4)) {  // NM-R72 c25: AP data path (init | ping [ip] [n] | route24 | stat | stop)
        n = args[0] == 'p' ? dataCmd(args, out, size) : dataCmd(args + 4, out, size);
        if (args[0] == 'd' && gD.up) wake(kEvMGlink);  // NM-R72 c32: wake hlosService()->cPump() right after data init
        return (unsigned)n < size ? (unsigned)n : size - 1;
    } else if (!strncmp(args, "ipa", 3)) {  // NM-R72 c29: captured 0x31 requests + SRAM table dumps (read-only)
        n = ipaQCmd(args + 3, out, size);
        return (unsigned)n < size ? (unsigned)n : size - 1;
    } else if (!strncmp(args, "c22", 3)) {  // NM-R72 c22: "c22" snapshot, "c22 live", "c22 bcr", "c22 mask N" (before start)
        n = ipaC22Cmd(args + 3, out, size);
        return (unsigned)n < size ? (unsigned)n : size - 1;
    } else if (!strncmp(args, "gsi", 3)) {  // NM-R72 c20: read-only GSI / SRAM probe ("gsi 1": + EE1/EE2 channel contexts)
        n = ipaGsiText(out, size, args[3] == ' ' && args[4] == '1');
        return (unsigned)n < size ? (unsigned)n : size - 1;
    } else if (!strncmp(args, "qr", 2)) {  // NM-R72 c14: the last QMI result text, nothing sent (c18: + IPA client replies)
        const unsigned off115=qr115(out,size);
        n = off115+snprintf(out+off115,size-off115,"qmi:\n%sipa:\n%s", native_modem_qmi, gIpaReply);
        return (unsigned)n < size ? (unsigned)n : size - 1;
    } else if (!strcmp(args,"bell56")) {
        return bell56Command(out,size);
    } else if (!strcmp(args,"dms55")) {
        // One GET_OPERATING_MODE. No set-mode, no follow-on query, no retransmit.
        if (!__atomic_load_n(&gGlinkMStarted,__ATOMIC_ACQUIRE) || gQmiCur>=0 ||
            __atomic_load_n(&gQmiMask,__ATOMIC_ACQUIRE) || gProvPhase || gTxCount ||
            *gGlinkM.tx.head!=*gGlinkM.tx.tail || kQ[1].svc!=2 || kQ[1].id!=0x2d)
            return snprintf(out,size,"dms55 not idle\n");
        unsigned before=cellWireTxn;
        gQmiFresh=true;
        __atomic_fetch_or(&gQmiMask,2u,__ATOMIC_ACQ_REL);
        for(unsigned i=0;i<80;i++){
            wake(kEvMGlink);
            IOSleep(50);
            if(!__atomic_load_n(&gQmiMask,__ATOMIC_ACQUIRE) && gQmiCur<0) break;
        }
        n=snprintf(out,size,"dms55 before=%u wire=%u at=%u mask=%x cur=%d\n%s",
                   before,cellWireTxn,cellWireMs,(unsigned)gQmiMask,gQmiCur,
                   before!=cellWireTxn ? native_modem_qmi : "no new wire\n");
        return (unsigned)n<size?(unsigned)n:size-1;
    } else if (!strncmp(args, "qmi", 3) || !strncmp(args, "online", 6)) {  // NM-R72 c14: read-only QMI queries / manual ONLINE
        const bool online = args[0] == 'o';
        gQmiFresh = true;
        __atomic_fetch_or(&gQmiMask, online ? 0x03u : 0x7eu, __ATOMIC_ACQ_REL);  // 0 set_opmode 1 get_opmode 2 ids 3 card 4 slots 5 serving 6 signal
        for (int w = 0; w < 120; ++w) {
            wake(kEvMGlink);
            IOSleep(50);
            if (!gQmiMask && gQmiCur < 0) break;
        }
        n = snprintf(out, size, "qmi %s mask=%x cur=%d\n%s", online ? "online" : "query", (unsigned)gQmiMask, gQmiCur, native_modem_qmi);
        return (unsigned)n < size ? (unsigned)n : size - 1;
    } else if (!strncmp(args, "ts", 2)) {  // NM-R72 c11: the 64-entry ring, oldest first: #i +ms k<kind> a b c len
        const uint32_t total = gRingN, cnt = total < kRing ? total : kRing;
        n = snprintf(out, size, "ring n=%u wrap=%u\n", total, total > kRing ? total - kRing : 0u);
        for (uint32_t i = total - cnt; i < total && n > 0 && (unsigned)n < size; ++i) {
            const Ev &e = gRing[i % kRing];
            n += snprintf(out + n, size - n, "#%u +%d k%u %x %08x %08x %u\n", i, (int)e.ms, (unsigned)e.kind, e.a, e.b, e.c, (unsigned)e.len);
        }
        if (n < 0) n = 0;
        return (unsigned)n < size ? (unsigned)n : size - 1;
    } else if (!strncmp(args, "start", 5)) {
        const char *q = args + 5;
        while (*q == ' ') ++q;
        int limit = 99;
        unsigned flags = 0;
        if (*q >= '0' && *q <= '9') {limit = 0; while (*q >= '0' && *q <= '9') limit = limit * 10 + (*q++ - '0');}
        while (*q == ' ') ++q;
        while (*q >= '0' && *q <= '9') flags = flags * 10 + (unsigned)(*q++ - '0');
        const int st = native_modem_stats[0];
        const bool again = st == 0 || (st < 0 && -st < MStarted) || (st > 0 && st < MStarted && st >= pdx_modem_limit);
        if (!gClientLock || native_adsp_stats[0] < StReady) n = snprintf(out, size, "MODEM adsp thread not serving (adsp st=%d)\n", (int)native_adsp_stats[0]);
        else if (gModemBusy || !again || __atomic_exchange_n(&cellStarted,1u,__ATOMIC_ACQ_REL)) n = snprintf(out, size, "MODEM busy or started (st=%d)\n", st);
        else {
            __atomic_store_n(&gModemBusy,true,__ATOMIC_RELEASE);
            gMFlags = flags;
            pdx_modem_limit = limit;
            __atomic_store_n(&gModemRequest, 1u, __ATOMIC_RELEASE);
            wake(kEvSend);
            n = snprintf(out, size, "MODEM start queued limit=%d flags=%u\n", limit, flags);
        }
    }
    if (n < 0) n = 0;
    if ((unsigned)n >= size) return size - 1;
    const volatile int32_t *m = native_modem_stats;
    n += snprintf(out + n, size - n,
                  "modem st=%d err=%d irq=%d slave=%d live=%d span=%dK img=%dK dtb=%dK ready_ms=%d glink in=%d out=%d ver=%d unk=%d scm=%d/%x vote=%x\n"
                  "text: %s\nscm: %s\n",
                  (int)m[0], (int)m[1], (int)m[2], (int)m[3], (int)(gPartMOk ? peekSlaveM() : -2), (int)m[5], (int)m[6], (int)m[7], (int)m[8],
                  (int)m[9], (int)m[10], (int)m[11], (int)m[12], (int)m[13], (unsigned)m[14], (unsigned)m[15], native_modem_text, native_modem_scm);
    if ((unsigned)n < size) {
        const volatile int32_t *h = native_modem_hlos;
        uint64_t alive = 0;
        if (gReadyAt) absolutetime_to_nanoseconds(mach_absolute_time() - gReadyAt, &alive);
        n += snprintf(out + n, size - n,
                      "hlos ipc=%d node=%d rx=%d tx=%d drop=%d hello=%d ctl=%d srv=%d last=%x unk=%d efs=%dK asg=%x\n"
                      "rmtfs open=%d alloc=%x r=%d w=%d kib=%d err=%d fmt=%d | pd req=%d hit=%d | tftp=%d | up=%dms alive=%llums ipc_ch=%d\n"
                      "hnames: %s\nhsrv: %s\nhlk: %s\n"
                      "c7 look=%d tftp rd=%d wr=%d err=%d in_err=%d unk=%d rbytes=%d wbytes=%d | cmds:",
                      (int)h[HChan], (int)h[HNode], (int)h[HRx], (int)h[HTx], (int)h[HTxDrop], (int)h[HHello], (int)h[HCtl], (int)h[HSrv],
                      (unsigned)h[HLast], (int)h[HUnk], (int)h[HEfs], (unsigned)h[RAsg], (int)h[ROpen], (unsigned)h[RAlloc], (int)h[RRead],
                      (int)h[RWrite], (int)h[RKiB], (int)h[RErr], (int)h[RFmt], (int)h[PReq], (int)h[PHit], (int)h[TReq], (int)h[HUp],
                      (unsigned long long)(alive / 1000000), gIpc ? 1 : 0, native_modem_hlos_text, native_modem_hlos_srv, native_modem_hlos_lk,
                      (int)h[HLook], (int)h[TRdOk], (int)h[TWrOk], (int)h[TErr], (int)h[TInErr], (int)h[TUnk], (int)h[TBytesR], (int)h[TBytesW]);
        for (int c = 0; c < 12 && (unsigned)n < size; ++c)
            if (h[HCmd + c]) n += snprintf(out + n, size - n, " %d:%d", c, (int)h[HCmd + c]);
        if ((unsigned)n < size) n += snprintf(out + n, size - n, "\n");
        if ((unsigned)n < size)
            n += snprintf(out + n, size - n, "c8 dhms req=%d alloc=%d free=%d q=%d err=%d kib=%d asg=%x ufs=%x | ssreq req=%d last=%x | tftp ro=%d miss=%d robytes=%d log=%d drop=%d\n",
                          (int)h[DReq], (int)h[DAlloc], (int)h[DFree], (int)h[DQuery], (int)h[DErr], (int)h[DKiB], (unsigned)h[DAsg], (unsigned)h[DUfs],
                          (int)h[SReq], (unsigned)h[SLast], (int)h[TRo], (int)h[TRoMiss], (int)h[TRoBytes], (int)h[TLog], (int)h[TLogDrop]);
        const volatile int32_t *a = native_modem_ipa;
        if ((unsigned)n < size)
            n += snprintf(out + n, size - n, "c9 ipa step=%x vote=%d sms=%x off=%x span=%x pas=%d x0=%x | p2p in=%x chg=%d out=%x | srv=%d:%x init=%d res=%x @%dms | indreg=%d drvcmpl=%d@%dms ind=%d other=%d rx=%d | fatal@%dms\n",
                          (unsigned)a[IStep], (int)a[IVote], (unsigned)a[ISms], (unsigned)a[IMemOff], (unsigned)a[ISpan], (int)a[IPas], (unsigned)a[IPasX0],
                          (unsigned)a[IP2pIn], (int)a[IP2pChg], (unsigned)a[IP2pOut], (int)a[ISrvNode], (unsigned)a[ISrvPort], (int)a[IInitTx],
                          (unsigned)a[IInitRes], (int)a[IInitMs], (int)a[IIndReg], (int)a[IDrvCmpl], (int)a[IDrvMs], (int)a[IIndTx], (int)a[IReqOther],
                          (int)a[IRx], (int)a[IFatalMs]);
        if ((unsigned)n < size)
            n += snprintf(out + n, size - n, "c10 ipa flav=%x hwv=%x ver=%x comp=%x->%x route=%x sms5c=%x off=%x size=%x\n",
                          (unsigned)a[IFlav], (unsigned)a[IHwVer], (unsigned)a[IVer], (unsigned)a[IComp0], (unsigned)a[IComp1],
                          (unsigned)a[IRoute], (unsigned)a[ISms], (unsigned)a[IMemOff], 8u * ((unsigned)a[ISms] & 0xffffu));
        if ((unsigned)n < size)  // NM-R72 c18
            n += snprintf(out + n, size - n, "c18 ipa c21 s497=%d pa=%x init=%u@%dms indreg@%dms ep=%u p2pout=%x flags=%x\n", (int)gIpaS497Rc,
                          (unsigned)gIpaS497Pa, (unsigned)gIpaInitLen, (int)gIpaInitAt, (int)gIpaIndRegAt, (gMFlags & 134217728u) ? 23u : 24u,
                          (unsigned)a[IP2pOut], (unsigned)gMFlags);
        const volatile int32_t *k = native_modem_r11;
        if ((unsigned)n < size)
            n += snprintf(out + n, size - n, "c11 sony ann=%x e3=%d e4=%d e6=%d other=%d last=%x.%x@%dms reqdrop=%d mlog=%d mdrop=%d | ring n=%d first@%d last@%d lasttx@%d\n",
                          (unsigned)k[KAnn], (int)k[KE3], (int)k[KE4], (int)k[KE6], (int)k[KOther], (unsigned)k[KLastSvc], (unsigned)k[KLastId],
                          (int)k[KLastMs], (int)k[KReqDrop], (int)k[KMlog], (int)k[KMlogDrop], (int)k[KRingN], (int)k[KRingFirst], (int)k[KRingLast],
                          (int)k[KLastTxMs]);
        int open = 0;
        for (const TfXfer &x : gTfx) open += x.on ? 1 : 0;
        if ((unsigned)n < size)
            n += snprintf(out + n, size - n, "c11 tf oack=%d to=%d unlink=%d dupreq=%d end ok=%d err=%d open=%d | glink ireq=%u max=%x last=%x grant=%u oversize=%u olast=%x omax=%x nointent=%u dropped=%u | pd skip=%d flags=%u\n",
                          (int)k[KOack], (int)k[KTo], (int)k[KUnlink], (int)k[KDup], (int)k[KEndOk], (int)k[KEndErr], open,
                          gGlinkM.ireq, gGlinkM.ireq_max, gGlinkM.ireq_last, gGlinkM.ireq_grant, gGlinkM.oversize, gGlinkM.oversize_last,
                          gGlinkM.oversize_max, gGlinkM.drop_noint, gGlinkM.dropped, (int)k[KPdSkip], gMFlags);
        if ((unsigned)n < size)
            n += snprintf(out + n, size - n, "c14 qmi sent=%d rx=%d to=%d ind=%d cur=%d mask=%x | dms=%d:%x nas=%d:%x uim=%d:%x\n",
                          (int)k[KQSent], (int)k[KQRx], (int)k[KQTo], (int)k[KQInd], gQmiCur, (unsigned)gQmiMask,
                          gQp[0].on ? (int)gQp[0].node : -1, gQp[0].port, gQp[1].on ? (int)gQp[1].node : -1, gQp[1].port,
                          gQp[2].on ? (int)gQp[2].node : -1, gQp[2].port);
        if ((unsigned)n < size)
            n += snprintf(out + n, size - n, "c17 e4 hit=%d miss=%d wr=%d tbl=%u over=%u | prov sent=%d aid_len=%u slot=%u phase=%u\n", (int)k[KE4Hit], (int)k[KE4Miss], (int)k[KE4Wr], gE4used, gE4over,
                          (int)k[KProvSent], gUimAidLen, gUimSlot, gProvPhase);
    }
    return (unsigned)n < size ? (unsigned)n : size - 1;
}

// NM-R72 c42. Only this boot thread schedules mutations while automatic mode is on.
extern "C" unsigned pdx_wifi_link(void);
namespace {
char cellReply[8192];
unsigned cellBooted,cellManual,cellActive;
bool cellFault(){
    return native_modem_ipa[IFatalMs] || c30.fault || nload(cn.fail) || nload(netAbort);
}
bool cellPause(unsigned ms){
    while(ms && nload(cellEnabled) && !cellFault()){
        unsigned step=ms>250?250:ms;
        IOSleep(step);ms-=step;
    }
    return nload(cellEnabled) && !cellFault();
}
bool cellStep(unsigned stage,const char *cmd,unsigned expected=0){
    if(!cellPause(0)) return false;
    nstore(cellStage,stage);
    while(__atomic_exchange_n(&cellOwner,1u,__ATOMIC_ACQUIRE)) if(!cellPause(50)) return false;
    bool ok=cellPause(0) && !gQmiMask && gQmiCur<0 && !gProvPhase;
    if(ok){
        nstore(cellSeen,0);
        modemCommand(cmd,cellReply,sizeof cellReply);
        for(unsigned i=0;i<1000 && (gQmiMask || gQmiCur>=0 || gProvPhase);++i){
            // START can take 60 s. Keep driving the GLINK timeout even if
            // auto off cancelled the pipeline after the command's 15 s wait.
            if(cellFault()){ok=false;break;}
            if(!nload(cellEnabled)) ok=false;
            wake(kEvMGlink);
            IOSleep(50);
        }
        ok=ok && !gQmiMask && gQmiCur<0 && !gProvPhase && (nload(cellSeen)&expected)==expected;
        bzero(cellReply,sizeof cellReply);
    }
    nstore(cellOwner,0);
    return ok && cellPause(0);
}
unsigned wifiIndex(){
    if(!pdx_wifi_link()) return 0;
    ifnet_t f=nullptr;
    if(ifnet_find_by_name("en0",&f)) return 0;
    ifaddr_t *list=nullptr;
    unsigned idx=0;
    if(!ifnet_get_address_list_family(f,&list,AF_INET) && list){
        for(unsigned i=0;list[i];i++){
            sockaddr_in a={};
            if(ifaddr_address(list[i],(sockaddr*)&a,sizeof a)) continue;
            unsigned ip=__builtin_bswap32(a.sin_addr.s_addr);
            if(ip && (ip>>16)!=0xa9fe && (ip>>24)!=127){idx=ifnet_index(f);break;}
        }
        ifnet_free_address_list(list);
    }
    ifnet_release(f);
    return idx;
}
bool cellCold(){
    for(auto &q:gQp) if(!q.on) return false;
    return c30.cold==1 && c30.can==28 && !c30.closed && gIpaModemReady &&
           !native_modem_ipa[IInitRes] && gIpaUcReady && !gModemBusy;
}
bool cellSimWait(){
    bool online=false,provisioned=false;
    for(;;){
        if(!cellStep(3,"qmi",0) || (!online && !cellPause(10000))) return false;
        bool card=(nload(cellSeen)&24)==24 && cellPhysical && gUimSlot==1 && gUimAidLen;
        if(!online){
            if(!cellStep(4,"online",3)) return false;
            online=true;
            if(!cellPause(20000)) return false;
        }
        if(!card) provisioned=false;
        if(card && !provisioned){
            if(!cellStep(5,"prov")) return false;
            provisioned=(nload(cellSeen)&128)!=0;
            if(!cellPause(17000)) return false;
        }
        if(card && provisioned && (nload(cellSeen)&40)==40 && cellSim && cellReg) return true;
        nstore(cellStage,6);
        if(!cellPause(60000)) return false;
    }
}
bool cellDial(){
    cellStartError=0;cellPkt=0;netRuntime=false;
    if(!cellStep(13,"pdn dial p1",7u<<QStart) || !gQmiHandle || !c30.connected ||
       !c30.armed || !netRuntime || !netWda || !gDataIp || !netGw || !gDataDns1) return false;
    unsigned ips[]={gDataIp,netGw,gDataDns1};
    for(unsigned ip:ips)
        if(!(ip>>24) || (ip>>24)==127 || (ip>>24)>=224) return false;
    // A drained worker left stop set. Re-enable RX replenishment before
    // probing the reused ring, never while its previous owner is live.
    if(netLive() || (cn.iface && !cn.registry) || !cellPause(0)) return false;
    nstore(cn.stop,0);nstore(cn.closing,0);nstore(cn.quiet,0);
    if(!cellStep(14,"data net probe") || !cn.probed) return false;
    nstore(cellWifi,wifiIndex());
    if(!cn.iface)
        return cellStep(15,"data net up auto") && netLive() && cn.registry;
    // Reuse the attached ifnet only after WDS disconnect and worker exit.
    if(!cn.registry || netLive() || !cellPause(0)) return false;
    nstore(cn.closing,0);nstore(cn.stop,0);nstore(cn.quiet,0);
    nstore(cn.automatic,1);nstore(cn.live,1);
    thread_t t=nullptr;
    if(kernel_thread_start(nworker,nullptr,&t)!=KERN_SUCCESS){nstore(cn.live,0);return false;}
    thread_deallocate(t);
    if(!nload(cellWifi)){cn.linkDown=false;nlink(true);}
    return true;
}
// A single auto-owned request, without chaining a failed START into runtime.
bool cellQuery(unsigned i){
    if(!cellPause(0) || gQmiMask || gQmiCur>=0 || gProvPhase ||
       __atomic_exchange_n(&cellOwner,1u,__ATOMIC_ACQUIRE)) return false;
    nstore(cellSeen,0);
    if(i==QPkt) cellPkt=0;
    if(i==5){cellReg=0;++cellNas;}
    __atomic_fetch_or(&gQmiMask,1u<<i,__ATOMIC_RELEASE);
    do {
        wake(kEvMGlink);IOSleep(50);
    }while((gQmiMask || gQmiCur>=0) && !cellFault());
    nstore(cellOwner,0);
    return cellPause(0) && (nload(cellSeen)&(1u<<i));
}
bool cellDrain(bool passive){
    nstore(cellStage,19);
    if(gQmiMask || gQmiCur>=0 || !netDown(false) || !cellPause(0)) return false;
    c30.armed=false;
    // Passive disconnect may already have retired the handle. A failed
    // STOP also needs readback before deciding whether to send it again.
    bool confirmed=cellPkt==1 && !gQmiHandle && !nload(netStopPending);
    if(!confirmed && (passive || nload(netStopPending) || !gQmiHandle)){
        if(!cellQuery(QPkt)) return false;
        confirmed=cellPkt==1;
    }
    if(!confirmed){
        if(!gQmiHandle) return false;
        nstore(netStopPending,1);
        if(!cellQuery(QStop) || !cellQuery(QPkt) || cellPkt!=1) return false;
        ++cellStops;
    }
    gQmiHandle=0;c30.connected=false;netRuntime=false;nstore(netStopPending,0);
    if(!netDown(false) || netLive() || cn.prod[0]!=cn.done[0] || cn.head!=cn.tail) return false;
    for(unsigned i=0;naddr();i++) if(i>=20 || !cellPause(250)) return false;
    cn.attempted=false;cn.probed=false;cn.hit=false;
    nstore(cellLost,0);nstore(cellPair,0);
    return true;
}
bool cellBackoff(bool cleanup){
    static const unsigned delay[]={5000,15000,30000,60000};
    unsigned n=nload(cellRetry);nstore(cellRetry,n+1);
    nstore(cellStage,20);
    for(unsigned ms=delay[n<3?n:3];ms;ms-=250){
        if(!cleanup && wifiIndex()) break;
        if(!cellPause(250)) return false;
    }
    return cellPause(0);
}
void cellRun(){
    nstore(cellStage,1);
    unsigned ready=0;
    while(true){
        IOSleep(1000);
        ready=native_adsp_stats[0]>=13?ready+1:0;
        if(nload(cellEnabled) && ready>=5 && dMs(0)>=185000) break;
        if(nload(cellStarted) || nload(cellManual)) return;
    }
    nstore(cellActive,1);
    if(!cellStep(2,"start 99 33554440") || !nload(cellStarted) || !cellPause(20000)) return;
    for(unsigned i=0;!cellCold();i++) if(i>=100 || !cellPause(1000)) return;
    if(!cellSimWait()) return;
    if(!cellStep(7,"data init net") || !gD.up || gD.initRc || !cellPause(2500) ||
       cStage()!=4 || !c30.installed || c30.result) return;
    while(!cellStep(8,"pdn setup 5s",63u<<QDpm) ||
          !cellStep(9,"pdn dds 0",(1u<<QDdsSw)|(1u<<QDds)) || !cellDds ||
          !cellStep(10,"pdn data",3u<<QDataOn) ||
          !cellStep(11,"pdn wda1",(1u<<QWda)|(1u<<QWdaGet)) || !netWda)
        if(!cellBackoff(true)) return;
    bool first=true,online=false,drain=false,lost=false;
    uint64_t since=0;
    while(cellPause(250)){
        unsigned wifi=wifiIndex();
        if(!online){
            nstore(cellWifi,wifi);
            if(drain || gQmiHandle || nload(netStopPending)){
                if(!cellDrain(lost)){
                    if(!cellBackoff(true)) return;
                    continue;
                }
                drain=false;
                if(lost && !cellBackoff(false)) return;
                lost=false;
                continue;
            }
            if(!first && wifi){
                nstore(cellStage,21);nstore(cellRetry,0);
                if(!cellPause(500)) return;
                continue;
            }
            if(!first){
                nstore(cellStage,22);
                if(!cellQuery(5) || !cellReg){
                    if(!cellBackoff(false)) return;
                    continue;
                }
                if(wifiIndex() || gQmiHandle) continue;
            }
            first=false;
            if(!cellDial()){
                // A rejected START owns no bearer. An unanswered one is
                // ambiguous and must be reconciled before another START.
                drain=gQmiHandle || netLive() || cn.attempted || !cellStartError;
                if(!drain) c30.armed=false;
                if(!cellBackoff(false)) return;
                continue;
            }
            online=true;since=0;nstore(cellRetry,0);
            continue;
        }
        lost=nload(cellLost) || !netLive();
        unsigned def=0,via=0;
        if(!wifi || nroute(RTM_GET,0,def,via) || def!=wifi) since=0;
        else if(!since) since=mach_absolute_time();
        if(lost || (since && dMs(since)>=18000)){
            online=false;drain=true;since=0;
            continue;
        }
        if(!!wifi!=!!nload(cellWifi)){
            nstore(cellWifi,wifi);
            cn.linkDown=wifi!=0;
            nstore(cn.automatic,1);nstore(cellPair,0);nlink(!wifi);
        }
        if(wifi){nstore(cellStage,18);continue;}
        if(nload(cellPair)==3){nstore(cellStage,17);continue;}
        nstore(cellStage,16);
        if(naddr()!=gDataIp) continue;
        unsigned idx=0,gw=0;
        if(nroute(RTM_GET,0,idx,gw) || idx!=ifnet_index(cn.iface) || gw!=netGw) continue;
        if(!nload(cellPair)){
            char reply[256]={};
            unsigned pair=0;
            for(unsigned i=0;i<2 && cellPause(0);i++){
                ntest(i!=0,reply,sizeof reply);
                if(!strncmp(reply,i?"test tcp ok=1":"test udp ok=1",13)) pair|=1u<<i;
            }
            nstore(cellPair,pair?pair:4);
        }
    }
}
}
// c121: setters race the READY edge on the same atomic word. Reads remain available. c122a adds mode 3.
static int expSet(const char *a) {
    while (*a == ' ') ++a;
    if (!*a) return -1;
    unsigned old = expGet(exp121.mode);
    if (old & ExpFrozen) return 3;
    if (*a < '0' || *a > '3') return 1;
    unsigned mode = (unsigned)(*a++ - '0');
    while (*a == ' ') ++a;
    if (*a) return 1;
    while (!__atomic_compare_exchange_n(&exp121.mode, &old, mode, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        if (old & ExpFrozen) return 3;
    return 0;
}
#include "ModemDialCmd123.inc"
namespace {
static unsigned ccAutoWaitMs126() {
    if (br76.rearm86 && !br76.stopped91 && br76.notified94) return 200u;
    if (!__atomic_load_n(&auto126.en, __ATOMIC_ACQUIRE)) return 0;
    const unsigned st = __atomic_load_n(&auto126.st, __ATOMIC_ACQUIRE);
    if (st >= A126Done || st == A126Off) return 0;
    if (st == A126Wait) {
        const unsigned now = dMs(0);
        if (now < 76000u) {
            const unsigned d = 76000u - now;
            return d > 60000u ? 60000u : d < 10u ? 10u : d;
        }
        return 200u;
    }
    if (st == A126Reopen) return 200u;
    return 100u;
}
static bool ccAutoDue126() {
    if (br76.rearmDue86(dMs(0))) return true;
    if (!__atomic_load_n(&auto126.en, __ATOMIC_ACQUIRE)) return false;
    const unsigned st = __atomic_load_n(&auto126.st, __ATOMIC_ACQUIRE);
    if (st >= A126Done || st == A126Off) return false;
    return st != A126Wait || dMs(0) >= 76000u;
}
static void ccAutoFail126(unsigned err, int detail = 0) {
    if (lk73) { IOLockLock(lk73); br76.clearAuto84(); IOLockUnlock(lk73); }
    auto126.err = err;
    auto126.detail = detail;
    auto126.endMs = dMs(0);
    __atomic_store_n(&auto126.st, A126Fail, __ATOMIC_RELEASE);
}
static bool ccAutoQueuePdn126(const char *cmd, unsigned nextSt, uint32_t clearBits, bool resetWda, unsigned now) {
    if (__atomic_load_n(&gQmiMask, __ATOMIC_ACQUIRE) || gQmiCur >= 0 || ddsBusy() || gProvPhase) return false;
    if (__atomic_exchange_n(&cellOwner, 1u, __ATOMIC_ACQUIRE)) return false;
    uint32_t agg = 5, prof = 0, ddsType = 1;
    const uint32_t mask = qmiPdnMask(cmd, agg, prof, ddsType);
    dds123.ok &= ~clearBits;
    if (resetWda) netWda = false;
    auto126.qmiMask = mask;
    auto126.toBase = (unsigned)native_modem_r11[KQTo];
    auto126.stageAt = now;
    gQmiAgg = agg; gQmiProfile = prof; gQmiDdsType = ddsType; gQmiFresh = true;
    __atomic_fetch_or(&gQmiMask, mask, __ATOMIC_ACQ_REL);
    nstore(cellOwner, 0);
    __atomic_store_n(&auto126.st, nextSt, __ATOMIC_RELEASE);
    wake(kEvMGlink);
    return true;
}
// NM-DAILY-G P15: a thawed bridge had working signalling but nobody armed the data call again.
static void ccRearmPump86() {
    if (!lk73 || !br76.rearmDue86(dMs(0)) || native_modem_ipa[IFatalMs] || c30.fault ||
        __atomic_load_n(&netAbort, __ATOMIC_ACQUIRE)) return;
    IOLockLock(lk73);
    br76.rearmTick86(dMs(0));
    native_modem_heal[4] = br76.rearm86; native_modem_heal[5] = br76.rearmOk86;
    native_modem_heal[6] = br76.rearmDrop86; native_modem_heal[7] = br76.rearmTries86;
    IOLockUnlock(lk73);
}
// Both checks run under lk73. Recheck them before final arm, since an
// intervening reset or carrier configuration invalidates the early path.
static bool ccSingle126();
static unsigned ccSingleSub126() {
    const auto &x=br76;
    unsigned m=0u;
    if(x.sahOpens93 != 1)m|=1u<<0;
    if(x.cycles96)m|=1u<<1;
    if(x.resetRequest92||x.lastResetReq132)m|=1u<<2;
    if(x.down95||x.restart94||x.stopped91)m|=1u<<3;
    return m;
}
static bool ccSingle126() { return ccSingleSub126()==0u; }
static unsigned ccStableSub126() {
    const auto &x=br76;
    unsigned m=0u;
    // A fresh store or a carrier push retains the original reset window.
    // IMSS Set completion is a setup prerequisite, not proof of SIP registration.
    if(__atomic_load_n(&native_data_persist_state,__ATOMIC_ACQUIRE) != 2 ||
       __atomic_load_n(&native_data_persist_header,__ATOMIC_ACQUIRE) ||
       __atomic_load_n(&native_data_persist_errors,__ATOMIC_ACQUIRE))m|=1u<<4;
    if(x.firstPush92 || x.firstConfig92)m|=1u<<5;
    if(x.abort91[0] || x.abort91[1] || x.firstReset91 || x.absent90)m|=1u<<6;
    if(!x.reg101)m|=1u<<7;
    if(!x.modeSeen89 || x.mode89)m|=1u<<8;
    if(x.nasRealLive128() < 2)m|=1u<<9;
    if(!(x.imssEn128 && x.imss128.stage == Bridge76::ImssDone128 && x.imss128.closed &&
         x.imss128.setHave && !x.imss128.setRes && !x.imss128.setErr))m|=1u<<10;
    if(x.ddsSwitching132)m|=1u<<11;
    if(x.lpaWriteOrActive136b())m|=1u<<12;
    if(x.voiceBusy132())m|=1u<<13;
    if(x.lpaIdleBatch136b())m|=1u<<17; // informational only; does not block
    return m;
}
static bool ccStable126() { return (ccStableSub126() & ~(1u<<17))==0u; }
// The first host IPv6 IMS C7 may precede the legacy 76 s timer.
// Permit this only on a registered, steady dual-NAS boot. Preserve
// the existing timer as fallback and all data-plane prerequisites.
static bool ccTimeReady126(unsigned now, unsigned *outSub=nullptr) {
    unsigned m=ccSingleSub126()|ccStableSub126();
    if(!br76.dsdsEn132||!br76.imsEn129)m|=1u<<14;
    if(br76.subNet132[0].reg!=1u)m|=1u<<15;
    if(now<76000u)m|=1u<<16;
    if(outSub)*outSub=m;
    return now>=76000u || ((m & ~((1u<<16)|(1u<<17)))==0u);
}
static void ccAutoPump126() {
    if (!lk73) return;
    const unsigned now = dMs(0);
    const unsigned st = __atomic_load_n(&auto126.st, __ATOMIC_ACQUIRE);
    if (st >= A126Done || st == A126Off) return;
    if (!__atomic_load_n(&auto126.en, __ATOMIC_ACQUIRE)) {
        IOLockLock(lk73); br76.clearAuto84(); IOLockUnlock(lk73);
        auto126.err = A126ErrHostOff;
        auto126.endMs = now;
        __atomic_store_n(&auto126.st, A126Off, __ATOMIC_RELEASE);
        return;
    }
    const bool fatal = native_modem_ipa[IFatalMs] != 0;
    const bool abort = __atomic_load_n(&netAbort, __ATOMIC_ACQUIRE) != 0;
    if (fatal || c30.fault || abort || __atomic_load_n(&cellEnabled, __ATOMIC_ACQUIRE) ||
        cn.iface || netLive() || ccOwner124()) {
        ccAutoFail126(A126ErrGuard, (int)((fatal ? 1 : 0) | (c30.fault ? 2 : 0) | (abort ? 4 : 0) |
            (cellEnabled ? 8 : 0) | (cn.iface ? 16 : 0) | (netLive() ? 32 : 0) | (ccOwner124() ? 64 : 0)));
        return;
    }
    IOLockLock(lk73);
    const unsigned s93 = br76.stage93, why93 = br76.reason93, com93 = br76.commit93;
    const unsigned r93 = br76.result93, e93 = br76.error93, a93En = br76.auto93En, arm93 = br76.arm93;
    const unsigned reg = br76.reg101, u125St = br76.u125.stage;
    const bool stp91 = br76.stopped91 != 0;
    const bool b123 = br76.busy123();
    unsigned preSub = 0u;
    const bool timeReady = st != A126Wait || ccTimeReady126(now, &preSub);
    if (st == A126Wait) {
        // Only a registered primary, completed setup and a stable session may queue.
        br76.a126EarlyHold84 = now<76000u && __atomic_load_n(&auto126.en,__ATOMIC_ACQUIRE) &&
            s93==5 && why93==10 && com93 && !r93 && !e93 && u125St==Bridge76::U125Idle &&
            dds123.st==DdsEnd && dds123.cur==1 && !dds123.curType && !ddsBusy() &&
            !(preSub & ~((1u<<9)|(1u<<16)|(1u<<17))) && !br76.protectedAuto84();
    }
    IOLockUnlock(lk73);

    if (stp91) { ccAutoFail126(A126ErrStop, 0); return; }
    if (b123) { ccAutoFail126(A126ErrBusy, 0); return; }

    switch (st) {
    case A126Wait: {
        if (netMode || netSealed || nload(netStopPending) || __atomic_load_n(&gD.up, __ATOMIC_ACQUIRE) || gD.initStep || gQmiHandle) {
            ccAutoFail126(A126ErrManual, 0); return;
        }
        if (s93 == 5 && (why93 != 10 || !com93 || r93 || e93)) {
            ccAutoFail126(A126ErrOnce93, (int)((why93 << 16) | (e93 & 0xffffu))); return;
        }
        if (now >= 76000u && !a93En && !arm93) {
            ccAutoFail126(A126ErrOnce93, -1); return;
        }
        if (dds123.st == DdsEnd && (dds123.cur != 1 || dds123.curType != 0)) {
            ccAutoFail126(A126ErrDds, (int)dds123.why); return;
        }
        if (now >= 180000u) { ccAutoFail126(A126ErrPreTO, 0); return; }
        const bool onceOk = (s93 == 5 && why93 == 10 && com93 && !r93 && !e93);
        const bool ddsOk = (dds123.st == DdsEnd && dds123.cur == 1 && dds123.curType == 0 && !ddsBusy());
        const bool regOk = (reg != 0 && u125St == Bridge76::U125Idle);
        const bool ipaOk = gIpaClk && c30.cold == 1 && !c30.closed && gD.va && gD.errSaved &&
            gIpaModemReady && !native_modem_ipa[IInitRes] && gIpaUcReady && cStage() == 1 && !c30.armed;
        const bool qmiIdle = !__atomic_load_n(&gQmiMask, __ATOMIC_ACQUIRE) && gQmiCur < 0 && !gProvPhase;
        ga5.change(ga5.preMask,ga5.preMs,(!onceOk?1u:0u)|(!regOk?2u:0u)|(!ddsOk?4u:0u)|
            (!ipaOk?8u:0u)|(!qmiIdle?16u:0u)|(!timeReady?32u:0u)|(nload(cellOwner)?64u:0u),now);
        ga5.change(ga5.preSub,ga5.preSubMs,preSub,now);
        if (!onceOk || !regOk || !ddsOk || !ipaOk || !qmiIdle || !timeReady) return;
        if (__atomic_exchange_n(&cellOwner, 1u, __ATOMIC_ACQUIRE)) return;
        if (netMode || gD.initStep || __atomic_load_n(&gD.up, __ATOMIC_ACQUIRE) || gQmiHandle) {
            nstore(cellOwner, 0);
            ccAutoFail126(A126ErrManual, 1);
            return;
        }
        IOLockLock(lk73);
        if (!__atomic_load_n(&auto126.en,__ATOMIC_ACQUIRE) || br76.stopped91 ||
            !ccTimeReady126(now) || br76.lpaWriteOrActive136b() ||
            br76.voiceBusy132() || br76.ddsSwitching132) {
            IOLockUnlock(lk73); nstore(cellOwner,0); return;
        }
        br76.a126Arming84=1u;
        br76.armingAt84=now;
        IOLockUnlock(lk73);
        netMode = true;
        gD.txOnly = false;
        gD.initRc = dInit();
        nstore(cellOwner, 0);
        auto126.startMs = now;
        auto126.dInitMs = dMs(0);
        auto126.stageAt = auto126.dInitMs;
        if (gD.initRc != 0 || c30.fault || !__atomic_load_n(&gD.up, __ATOMIC_ACQUIRE)) {
            ccAutoFail126(A126ErrInit, gD.initRc);
            return;
        }
        __atomic_store_n(&auto126.st, A126C30, __ATOMIC_RELEASE);
        wake(kEvMGlink);
        return;
    }
    case A126C30: {
        const int cs = cStage();
        if (cs < 0 || c30.fault || !__atomic_load_n(&gD.up, __ATOMIC_ACQUIRE)) {
            ccAutoFail126(A126ErrC30, cs); return;
        }
        if (cs == 4 && c30.installed && !c30.result && !c30.closed) {
            auto126.c30Ms = now;
            if (!ccAutoQueuePdn126("port", A126Port, (1u << QDpm) | (1u << QWda) | (1u << QDsdBind), true, now)) {
                if (now - auto126.stageAt > 12000u) ccAutoFail126(A126ErrC30TO, cs);
            }
            return;
        }
        if (now - auto126.stageAt > 12000u) ccAutoFail126(A126ErrC30TO, cs);
        return;
    }
    case A126Port: {
        if (__atomic_load_n(&gQmiMask, __ATOMIC_ACQUIRE) || gQmiCur >= 0) {
            if (now - auto126.stageAt > 12000u) ccAutoFail126(A126ErrPortTO, gQmiCur);
            return;
        }
        const uint32_t need = (1u << QDpm) | (1u << QWda) | (1u << QDsdBind);
        if ((unsigned)native_modem_r11[KQTo] != auto126.toBase || (dds123.ok & need) != need || !netWda) {
            ccAutoFail126(A126ErrPort, (int)((dds123.ok & need) | (netWda ? 0x100u : 0u)));
            return;
        }
        auto126.portMs = now;
        if (!ccAutoQueuePdn126("data", A126Data, (1u << QDataOn) | (1u << QDsdSys), false, now)) {
            if (now - auto126.stageAt > 12000u) ccAutoFail126(A126ErrPortTO, -2);
        }
        return;
    }
    case A126Data: {
        if (__atomic_load_n(&gQmiMask, __ATOMIC_ACQUIRE) || gQmiCur >= 0) {
            if (now - auto126.stageAt > 12000u) ccAutoFail126(A126ErrDataTO, gQmiCur);
            return;
        }
        const uint32_t need = (1u << QDataOn) | (1u << QDsdSys);
        if ((unsigned)native_modem_r11[KQTo] != auto126.toBase || (dds123.ok & need) != need) {
            ccAutoFail126(A126ErrData, (int)(dds123.ok & need));
            return;
        }
        auto126.dataMs = now;
        if (!ccAutoQueuePdn126("wda1", A126Wda, (1u << QWda) | (1u << QWdaGet), true, now)) {
            if (now - auto126.stageAt > 12000u) ccAutoFail126(A126ErrDataTO, -2);
        }
        return;
    }
    case A126Wda: {
        if (__atomic_load_n(&gQmiMask, __ATOMIC_ACQUIRE) || gQmiCur >= 0) {
            if (now - auto126.stageAt > 12000u) ccAutoFail126(A126ErrWdaTO, gQmiCur);
            return;
        }
        const uint32_t need = (1u << QWda) | (1u << QWdaGet);
        if ((unsigned)native_modem_r11[KQTo] != auto126.toBase || (dds123.ok & need) != need || !netWda) {
            ccAutoFail126(A126ErrWda, (int)((dds123.ok & need) | (netWda ? 0x100u : 0u)));
            return;
        }
        auto126.wdaMs = now;
        auto126.stageAt = now;
        __atomic_store_n(&auto126.st, A126Reopen, __ATOMIC_RELEASE);
        return;
    }
    case A126Reopen: {
        if (now >= 220000u) { ccAutoFail126(A126ErrReopenTO, (int)ccReady123()); return; }
        if (ccReady123()) return;
        IOLockLock(lk73);
        // Keep session selection and arm atomic against the CC reset observer.
        auto &x = br76;
        if (!__atomic_load_n(&auto126.en,__ATOMIC_ACQUIRE) || x.lpaWriteOrActive136b() ||
            x.voiceBusy132() || x.ddsSwitching132 || (now<76000u&&!ccTimeReady126(now))) {
            IOLockUnlock(lk73); return;
        }
        if (!x.reopened123()) {
            const bool single = ccSingle126();
            const bool early = ccStable126();
            if (!single || (!early && now < 130000u)) { IOLockUnlock(lk73); return; }
            x.single126 = 1;
        }
        const unsigned rc = br76.arm123();
        if (rc == 0) {
            // Recheck held transactions while arm and the client's binding are still locked.
            if(x.a126EarlyHold84 && x.re124.holdNow)x.holds124();
            x.clearAuto84();
        }
        IOLockUnlock(lk73);
        if (rc != 0) { ccAutoFail126(A126ErrArm, (int)rc); return; }
        nstore(cc124.txOpen, 1u);
        auto126.armMs = now;
        auto126.endMs = now;
        __atomic_store_n(&auto126.st, A126Done, __ATOMIC_RELEASE);
        return;
    }
    default: ccAutoFail126(A126ErrGuard); return;
    }
}
}  // namespace
static void expAdvance(unsigned &pos, unsigned size, int w) {
    if (w > 0) pos = (unsigned)w >= size - pos ? size - 1 : pos + (unsigned)w;
}
static unsigned expCommand(const char *a, char *out, unsigned size) {
    int rc = expSet(a);
    if (!size) return 0;
    out[0] = 0;
    const Exp121 &e = exp121;
    const QcomGlinkUnknown &s = e.a;
    unsigned mode = expGet(e.mode), count = expGet(e.requests), pos = 0;
    if (pos + 1 < size)
        expAdvance(pos, size, snprintf(out + pos, size - pos, "exp rc=%d mode=%u locked=%u now=%d\n"
            "A unk=%u ack=%u retry=%u first=%u last=%u intent=%u data=%u close=%u ireq=%u follow=%u\n"
            "B ann=%u req=%u bad=%u short=%u resp_ok/fail/full=%u/%u/%u ind_ok/fail/full=%u/%u/%u\n",
            rc, mode & 3u, mode >> 2, (int)ipaMs(), expGet(s.opens), expGet(s.ack), expGet(s.retry),
            expGet(s.first_ms), expGet(s.last_ms), expGet(s.intent), expGet(s.data), expGet(s.close),
            expGet(s.req), expGet(s.follow_ms), expGet(e.ann), count, expGet(e.bad), expGet(e.shortHeader),
            expGet(e.ok[0]), expGet(e.fail[0]), expGet(e.full[0]), expGet(e.ok[1]), expGet(e.fail[1]), expGet(e.full[1])));
    for (unsigned i = 0; i < count && i < ExpRows && pos + 1 < size; ++i) {
        const ExpRow &r = e.rows[i];
        expAdvance(pos, size, snprintf(out + pos, size - pos, "%u ms=%u id=%x len=%u txn=%u tid=%u resp=%u ind=%u\n",
            i + 1, r.ms, r.id, r.len, r.txn, r.tid, expGet(r.resp), expGet(r.ind)));
    }
    const auto &c = e.c;
    unsigned cSeen = expGet(c.seen), cTxOk = expGet(c.txOk), cRx = expGet(c.rx), cR51 = expGet(c.r51);
    if (pos + 1 < size)
        expAdvance(pos, size, snprintf(out + pos, size - pos,
            "C seen=%u bad_ann=%u ann_ms=%d node=%u port=%u inst=0x%x st=%u tx=%u/%u/%u/%u/%u tx_ms=%d "
            "rx=%u resp=%u ind=%u ind52=%u rx_bad=%u r51=%u r51_ms=%d r51_txn=%u r51_len=%u res=0x%x err=0x%x\n",
            cSeen, expGet(c.badAnn), cSeen ? (int)expGet(c.annMs) : -1,
            expGet(c.node), expGet(c.port), expGet(c.inst), expGet(c.state),
            expGet(c.txQueued), cTxOk, expGet(c.txFail), expGet(c.txAgain), expGet(c.txFull),
            cTxOk ? (int)expGet(c.txMs) : -1,
            cRx, expGet(c.resp), expGet(c.ind), expGet(c.ind52), expGet(c.rxBad),
            cR51, cR51 ? (int)expGet(c.r51Ms) : -1, cR51 ? expGet(c.r51Txn) : 0u, cR51 ? expGet(c.r51Len) : 0u,
            cR51 ? expGet(c.r51Res) : 0xffffu, cR51 ? expGet(c.r51Err) : 0xffffu));
    for (unsigned i = 0; i < cRx && i < ExpRows && pos + 1 < size; ++i) {
        const Exp5aRow &r = c.rows[i];
        expAdvance(pos, size, snprintf(out + pos, size - pos,
            "C%u ms=%d fl=0x%x txn=%u id=0x%x len=%u ok=%u res=0x%x err=0x%x\n",
            i + 1, (int)r.ms, r.flags, r.txn, r.id, r.len, r.ok, r.res, r.err));
    }
    return pos;
}

// c120: "MODEM lag" reads; "MODEM lag m i p t [nth x4]" sets, only before READY.
static unsigned lagCommand(const char *a,char *out,unsigned size){
    while(*a==' ')++a;
    int rc=-1;
    if(*a)rc=gReadyAt?3:lag120.set(a);
    int n=snprintf(out,size,"lag rc=%d now=%d held=%u sent=%u full=%u dup=%u gone=%u\n",rc,(int)ipaMs(),lag120.held,lag120.sent,lag120.full,lag120.dup,lag120.gone);
    for(const Lag120::Slot &x:lag120.s){
        if(n<0 || (unsigned)n>=size)break;
        n+=snprintf(out+n,size-n,"%x ms=%u nth=%u st=%u rq=%d due=%d q=%d tx=%d rc=%d seen=%u t=",x.port,x.ms,x.nth,x.st,(int)x.rq,(int)x.due,(int)x.q,(int)x.tx,(int)x.rc,x.seen);
        for(unsigned k=0;k<x.seen && k<Lag120::kTimes && (unsigned)n<size;k++)n+=snprintf(out+n,size-n,"%d,",(int)x.at[k]);
        if((unsigned)n<size)n+=snprintf(out+n,size-n,"\n");
    }
    return n<0?0:(unsigned)n<size?(unsigned)n:size-1;
}
static unsigned esimCommand(const char *,char *,unsigned,unsigned attempt=0);
// Retry only transient UIM open-logical-channel (phase=1) failures within
// the remaining CTL_SYNC gate109 deadline (2500 ms minus 250 ms margin).
static bool isTransientIsdrOpenErr109(unsigned res, unsigned err) {
    // Positive list. Never reopen an ambiguous successful allocation or
    // a malformed response. Do not guess vendor-specific permanent codes.
    if(res!=1u)return false;
    switch(err){
    case 2u: case 3u: case 0x17u: case 0x34u: case 0x5au:
        return true;
    default:
        return false;
    }
}
static bool retryLocked109(unsigned delayMs) {
    const unsigned lph=__atomic_load_n(&es.lastPhase,__ATOMIC_ACQUIRE);
    const unsigned lres=__atomic_load_n(&es.lastRes,__ATOMIC_ACQUIRE);
    const unsigned lerr=__atomic_load_n(&es.lastErr,__ATOMIC_ACQUIRE);
    if(!lk73 || __atomic_load_n(&native_modem_ipa[IFatalMs],__ATOMIC_ACQUIRE) || __atomic_load_n(&gModemBusy,__ATOMIC_ACQUIRE) ||
       __atomic_load_n(&gQmiMask,__ATOMIC_ACQUIRE) || __atomic_load_n(&gQmiCur,__ATOMIC_ACQUIRE)>=0 || __atomic_load_n(&gProvPhase,__ATOMIC_ACQUIRE) ||
       __atomic_load_n(&es.phase,__ATOMIC_ACQUIRE) ||
       __atomic_load_n(&es.ch,__ATOMIC_ACQUIRE) ||
       !__atomic_load_n(&es.slot,__ATOMIC_ACQUIRE) || !__atomic_load_n(&es.valid,__ATOMIC_ACQUIRE) || !__atomic_load_n(&cellPhysical,__ATOMIC_ACQUIRE) || nload(ev79.close))return false;
    if(lph!=1u || !isTransientIsdrOpenErr109(lres,lerr))return false;
    const auto &x=br76;
    const unsigned now=dMs(0);
    constexpr unsigned kGateBudgetMs=2250u; // 2500 ms gate109 timeout - 250 ms margin
    const unsigned e0=now-x.gate109[0].at;
    const unsigned e1=now-x.gate109[1].at;
    const bool q0=x.gate109[0].pending && e0<kGateBudgetMs && (kGateBudgetMs-e0)>delayMs;
    const bool q1=x.gate109[1].pending && e1<kGateBudgetMs && (kGateBudgetMs-e1)>delayMs;
    // Respect the oldest pending sync when both channels are queued.
    const bool ok=(q0||q1) && (!x.gate109[0].pending||q0) && (!x.gate109[1].pending||q1) &&
                  !x.tape.ready && !x.firstReset91 && !x.cycles96 && !x.resetRequest92 &&
                  !x.lastResetReq132 && !x.down95 && !x.restart94 && !x.sec132.rebind133 &&
                  !x.stopped91 && !x.isdrExtBusy133 && !x.lpaBusy136b() &&
                  cbq_server_find(&br76.b,11)!=nullptr;
    return ok;
}
static bool retryEarlyIsdr109(unsigned delayMs) {
    if(!lk73)return false;
    IOLockLock(lk73);
    const bool ok=retryLocked109(delayMs);
    IOLockUnlock(lk73);
    return ok;
}
extern "C" void pdx_cell_boot(void){
    if(__atomic_exchange_n(&cellBooted,1u,__ATOMIC_ACQ_REL)) return;
    if(!nload(cellEnabled)){
        Ga5Trace::put(ga5.boot,lossClock());
        nstore(early76,1);
        for(unsigned i=0;i<35 && native_adsp_stats[0]<StChannel;i++)IOSleep(1000);
        if(native_adsp_stats[0]<StReady || nload(cellStarted) || nload(cellManual) ||
           __atomic_exchange_n(&cellOwner,1u,__ATOMIC_ACQUIRE)){nstore(early76,2);return;}
        esimCommand("wake",cellReply,sizeof cellReply);
        if(!strncmp(cellReply,"wake-ok",7)){
            nstore(early76,3);
            Ga5Trace::put(ga5.queued,lossClock());
            __atomic_store_n(&br76.bootUimPending,1u,__ATOMIC_RELEASE);
            modemCommand("start 99 33554440",cellReply,sizeof cellReply);
            nstore(early76,nload(cellStarted)?4:5);
            // Wait for UIM on the existing boot thread, never on the GLINK worker.
            if(nload(cellStarted)){
                // UIM can be available long before the legacy 14 s probe.
                // Wait for both a real host request and service discovery.
                // Never sleep under lk73 or dispatch onto a busy QMI channel.
                const unsigned startUim=dMs(0);
                for(unsigned k=0;k<140 && dMs(0)-startUim<14000u;k++){
                    if(lk73 && nload(ev79.uim)){
                        IOLockLock(lk73);
                        // An early CTL sync now waits for the same capability
                        // as GET_CARD_STATUS. Kick its probe independently of
                        // host UIM traffic to avoid a circular dependency.
                        const bool wantUim=br76.held89 || br76.gate109[0].pending ||
                            br76.gate109[1].pending;
                        const bool due=wantUim && !br76.stopped91 &&
                            cbq_server_find(&br76.b,11)!=nullptr;
                        IOLockUnlock(lk73);
                        if(due && !__atomic_load_n(&gModemBusy,__ATOMIC_ACQUIRE) && !__atomic_load_n(&gQmiMask,__ATOMIC_ACQUIRE) && __atomic_load_n(&gQmiCur,__ATOMIC_ACQUIRE)<0)break;
                    }
                    IOSleep(100);
                }
                Ga5Trace::put(ga5.probe,lossClock());
                for(unsigned i=0;i<3 && !(__atomic_load_n(&es.slot,__ATOMIC_ACQUIRE)&&__atomic_load_n(&es.valid,__ATOMIC_ACQUIRE)&&__atomic_load_n(&cellPhysical,__ATOMIC_ACQUIRE));i++){
                    if(__atomic_load_n(&native_modem_ipa[IFatalMs],__ATOMIC_ACQUIRE)||__atomic_load_n(&gModemBusy,__ATOMIC_ACQUIRE)||__atomic_load_n(&gQmiMask,__ATOMIC_ACQUIRE)||__atomic_load_n(&gQmiCur,__ATOMIC_ACQUIRE)>=0){
                        Ga5Trace::put(ga5.probeBlock,(__atomic_load_n(&native_modem_ipa[IFatalMs],__ATOMIC_ACQUIRE)?1u:0u)|
                            (__atomic_load_n(&gModemBusy,__ATOMIC_ACQUIRE)?2u:0u)|(__atomic_load_n(&gQmiMask,__ATOMIC_ACQUIRE)?4u:0u)|(__atomic_load_n(&gQmiCur,__ATOMIC_ACQUIRE)>=0?8u:0u));break;
                    }
                    __atomic_fetch_or(&gQmiMask,1u<<4,__ATOMIC_RELEASE);
                    for(unsigned j=0;j<90;j++){
                        wake(kEvMGlink);IOSleep(50);
                        if(!__atomic_load_n(&gQmiMask,__ATOMIC_ACQUIRE)&&__atomic_load_n(&gQmiCur,__ATOMIC_ACQUIRE)<0)break;
                    }
                    if(!(__atomic_load_n(&es.slot,__ATOMIC_ACQUIRE)&&__atomic_load_n(&es.valid,__ATOMIC_ACQUIRE)&&__atomic_load_n(&cellPhysical,__ATOMIC_ACQUIRE)) && i<2){
                        // A partially populated early answer must not consume
                        // the original retry at the legacy probe point.
                        const unsigned elapsed=dMs(0)-startUim;
                        IOSleep(i==1 && elapsed<12000u ? 14000u-elapsed : 2000u);
                    }
                }
                Ga5Trace::put(ga5.probeExit,lossClock());
                if(__atomic_load_n(&es.slot,__ATOMIC_ACQUIRE)&&__atomic_load_n(&es.valid,__ATOMIC_ACQUIRE)&&!__atomic_load_n(&native_modem_ipa[IFatalMs],__ATOMIC_ACQUIRE)){
                    Ga5Trace::put(ga5.isdr,lossClock());
                    static constexpr unsigned kIsdrBackoff[3]={100u,150u,250u};
                    esimCommand("isdr",cellReply,sizeof cellReply,1u);
                    for(unsigned r=0;r<3u && retryEarlyIsdr109(kIsdrBackoff[r]);++r){
                        IOSleep(kIsdrBackoff[r]);
                        esimCommand("isdr",cellReply,sizeof cellReply,r+2u);
                        if(Ga5Trace::get(ga5.isdrTries)!=r+2u)break;
                    }
                }
                Ga5Trace::put(ga5.done,lossClock());
            }
            __atomic_store_n(&br76.bootUimPending,0u,__ATOMIC_RELEASE);
        }else nstore(early76,6);
        bzero(cellReply,sizeof cellReply);
        nstore(cellOwner,0);
        return;
    }
    cellRun();
    if(nload(cellEnabled) && cellFault()){
        nstore(cellErr,nload(cellStage));nstore(cellStage,99);
        nstore(cellEnabled,0);
        if(netMode){
            netDown();
            if(gQmiHandle && !gQmiMask && gQmiCur<0) modemCommand("pdn stop",cellReply,sizeof cellReply);
            if(!cellFault() && !gQmiHandle && !netLive()) modemCommand("data stop",cellReply,sizeof cellReply);
            bzero(cellReply,sizeof cellReply);
        }
    }
    // Non-repeatable cold init cannot safely be replayed in place.
    if(nload(cellEnabled)){nstore(cellErr,nload(cellStage));nstore(cellStage,98);}
    nstore(cellActive,0);
}

#include "PdxBaseband.inc"
#include "PdxEsim.inc"
namespace {
#include "PdxFreeze79.inc"
#include "PdxGa5Dump.inc"
}
extern "C" unsigned pdx_modem_ctl(const char *args,char *out,unsigned size){
    const bool separated=args && *args==' ';
    while(*args==' ') ++args;
    // The independent LOC bridge must not take manual ownership of cellular auto.
    if (!strncmp(args,"gnss",4)) {
        const int mode = separated ? pdxGnssModeArg(args + 4) : -2;
        if (mode == -2) return snprintf(out,size,"ERR MODEM gnss [0|1|2]\n");
        const int rc = mode < 0 ? 0 : pdxGnssBridgeStart(&kGnssOps,(unsigned)mode);
        const int n = snprintf(out,size,"rc=%d ",rc);
        if (n < 0 || (unsigned)n >= size) return 0;
        const int m = pdxGnssBridgeStatus(out+n,size-(unsigned)n);
        return m < 0 ? 0 : (unsigned)m < size-(unsigned)n ? (unsigned)n+(unsigned)m : size-1;
    }
    if(!strncmp(args,"ga5",3)){
        const char *a=args+3;
        while(*a==' ')++a;
        if(!*a)return ga5Dump(out,size);
        if(out&&size)out[0]=0;
        return 0;
    }
    if(!strcmp(args,"proof79"))return ev79.read(out,size);
    bool stop=!strcmp(args,"data net down") || !strcmp(args,"pdn stop") || !strcmp(args,"data stop");
    if(stop || !strcmp(args,"auto off")){
        nstore(cellEnabled,0);
        for(unsigned i=0;i<40 && nload(cellActive);i++) IOSleep(25);
    }
    if(!strcmp(args,"auto on") && !nload(cellActive) && !nload(cellStarted) && !nload(cellManual) && !nload(cellErr) && !ccBusy123() && !ccAutoActive126() && !netMode)
        nstore(cellEnabled,1);
    if(!strncmp(args,"auto",4)){
        unsigned idx=0,gw=0;
        if(cn.iface) nroute(RTM_GET,0,idx,gw);
        return snprintf(out,size,"auto=%u stage=%u err=%u retries=%u start=%u adsp=%d cold=%d can=%u sim=%u reg=%u installed=%u wds=%u runtime=%u wifi=%u en1=%u default=%u via=%x pair=%u live=%u lost=%u fail=%u fatal=%d seen=%x busy=%u losses=%u end=%u dialErr=%u qcur=%d mask=%x handle=%x stops=%u nas=%u to=%d timeoutId=%u txn=%u wire=%u at=%u rxAtTo=%u late=%u queued=%u\n",
            nload(cellEnabled),nload(cellStage),nload(cellErr),nload(cellRetry),nload(cellStarted),
            (int)native_adsp_stats[0],c30.cold,c30.can,cellSim,cellReg,c30.installed,cellPkt,netRuntime,
            nload(cellWifi),cn.iface?ifnet_index(cn.iface):0,idx,gw,nload(cellPair),netLive(),nload(cellLost),
            nload(cn.fail),(int)native_modem_ipa[IFatalMs],nload(cellSeen),nload(cellOwner),cellLossCount,cellEnd,cellStartError,gQmiCur,(unsigned)gQmiMask,
            gQmiHandle,cellStops,cellNas,(int)native_modem_r11[KQTo],cellTimeout,cellLastTxn,cellLastTx,cellWireMs,cellLastRx,cellLate,gTxCount);
    }

    if(!strcmp(args,"exp") || !strncmp(args,"exp ",4))return expCommand(args+3,out,size);
    if(!strcmp(args,"cc") || !strncmp(args,"cc ",3))return ccCommand(args+2,out,size);
    if(!strcmp(args,"lag") || !strncmp(args,"lag ",4))return lagCommand(args+3,out,size);
#if PDX_DEV_DIAG
    if(!strcmp(args,"depth") || !strncmp(args,"depth ",6))
        return depthRead(args[5]?args+6:"",out,size);
    if(!strcmp(args,"loss") || !strncmp(args,"loss ",5))
        return lossRead(args[4]?args+5:"",out,size);
#else
    // Reject before changing ownership, manual mode or votes.
    const char *const disabled[] = {"depth", "loss"};
    for (const char *key : disabled) {
        unsigned k = (unsigned)strlen(key);
        if (!strncmp(args,key,k) && (!args[k] || args[k]==' '))
            return snprintf(out,size,"ERR MODEM diagnostic disabled\n");
    }
#endif
    bool readOnly=!strcmp(args,"bb stat") || !strcmp(args,"bb trace") || !strcmp(args,"bb diag") || !strcmp(args,"bb usage125") || !strcmp(args,"bb auto93") || !strcmp(args,"bb naspool") || !strcmp(args,"bb wms128") || !strcmp(args,"bb imss128") || !strcmp(args,"bb ims129") || !strcmp(args,"bb voice130") || !strcmp(args,"bb dsds132") || !strcmp(args,"bb dsds") || !strcmp(args,"bb lpa133") || !strcmp(args,"bb lpa") || !strcmp(args,"bb s2diag134") || !strcmp(args,"bb s2roam") || !strcmp(args,"bb s2svc135") || !strcmp(args,"bb s2svc") || !strcmp(args,"bb fast5g136") || !strcmp(args,"bb fast5g") || !strcmp(args,"bb s2stab136b") || !strcmp(args,"bb s2stab") || !strcmp(args,"bb fix84") || !strcmp(args,"bb feat85") || !strncmp(args,"bb feat85 ",10) || !strcmp(args,"bb deny85") || !strcmp(args,"bb voice86") || !strncmp(args,"bb voice86 ",11) || !strncmp(args,"bb fix84 ",9) || !strcmp(args,"bb rst84") || !strncmp(args,"bb rst84 ",9) || !strcmp(args,"bb pdp110") || !strcmp(args,"bb c76") || !strncmp(args,"bb c76 ",7) || !strncmp(args,"bb events ",10) || !strcmp(args,"esim stat") || !*args || !strcmp(args,"qr") || !strcmp(args,"data stat") ||
        !strcmp(args,"data net stat") || !strcmp(args,"data net test udp") ||
        !strcmp(args,"data net test tcp");
    if(!readOnly && nload(cellActive)) return snprintf(out,size,"MODEM busy: auto draining\n");
    if(!readOnly && nload(cellEnabled)) return snprintf(out,size,"auto active: MODEM auto off first\n");
    if(__atomic_exchange_n(&cellOwner,1u,__ATOMIC_ACQUIRE)) return snprintf(out,size,"MODEM busy\n");
    if(!readOnly) nstore(cellManual,1);
    unsigned n=!strncmp(args,"bb ",3) ? bbProbe(args+3,out,size) : !strncmp(args,"esim ",5) ? esimCommand(args+5,out,size) : modemCommand(args,out,size);
    nstore(cellOwner,0);
    return n;
}
