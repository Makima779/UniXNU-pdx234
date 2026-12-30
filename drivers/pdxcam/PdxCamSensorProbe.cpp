// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 NM-CAM c10/c12: camera sensor chip-ID probe and single-frame capture, driven only by the USB 27027 command "CAMHW ...".
//
// Nothing touches hardware at boot: no static constructor, no interrupt handler; c17 only registers the service "PdxCamLive"
// (PdxCamLiveService.cpp), whose thread exists while cameracaptured streams. The flow, the whitelists and the undo logic
// are in PdxCamHwCore.h and PdxCamStreamCore.h; this file only supplies register windows, the shared RPMh/GCC/SPMI owners and the I2C engine core.
//
//   CAMHW RO            level 0: PMIC GPIO ownership, RPMh votes, GCC and pin registers (read only)
//   CAMHW BUS           turns on the GCC camera AHB/XO branches, reads camcc, turns them off again
//   CAMHW PWR|CLK|CCI|ID [563]   levels 1..4, each ending in a full power-down; default module IMX663, 563 = IMX563
//   CAMHW STAT          counters and which levels have passed
// c12, front IMX663 only, each needing every earlier one to have passed since boot:
//   CAMHW SMRO          read only: apps SMMU streams and banks, command database names, vote table room, PHY supplies
//   CAMHW CLK24         MCLK3 at 24 MHz from PLL2, chip ID read again
//   CAMHW SMBANK [n]    read only: context bank n, or the one the camera would get
//   CAMHW SMSTEP        c13: builds the tables, then one SMMU write per command, naming the next one
//   CAMHW SMAP          translation context for the camera stream, checked, removed
//   CAMHW IFRST         IFE-Lite clocks, versions, CSID reset, interconnect handshake
//   CAMHW PHY           sensor streaming into CSIPHY3 and the CSID receiver; nothing is written to memory
//   CAMHW FRAME|IMAGE   one frame into the mapped buffer: test pattern | picture
//   CAMHW STREAM [n]    c16: n frames (8..600, default 120) through three buffers, exposure adjusted on the way
//   CAMHW DUMP <offset> 21504 bytes of the last good frame as base64
//   CAMHW OFF           tries an unfinished teardown again
// c17, the path the camera app uses (PdxCamLiveCore.h); every other command answers "busy" while it runs:
//   CAMHW LIVE          state, counters and the last session's log
//   CAMHW LIVE n [ms]   self test: a session that takes n frames, keeping each for that long
//   CAMHW LIVE STOP     ends the running session, whoever owns it
//   CAMHW CRUMB         c22: how far the rear path got before the last restart, and the power controller's own restart log (read only)
//   CAMHW FLIP 0..3     mirroring the converter applies: bit 0 horizontal, bit 1 vertical

extern "C" int pdx_vpu_off(void);
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/c++/OSMetaClass.h>
#include <mach/kmod.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <sys/errno.h>

#include "../pdxaudio/AppsSmmuLock.h"
#include "../pdxaudio/GeniI2c.h"
#include "BootResetCore.h"
#include "PdxCamHwCore.h"
#include "PdxCamStreamCore.h"
static int wirePark();
#define PDX_LENS_PARK() wirePark()
#include "PdxCamRCommand.h"
static void pdxWireFrame();
#define PDX_WIRE_OWNER 1
#include "PdxCamLiveCore.h"
#include "PdxWire.h"
#include "../source/drivers/SonyButtons/SonyShutter.h"
#include "PdxCamEnc.h"
#include "PdxCamCrumb.h"

extern "C" {
extern uint64_t gPhysBase, gPhysSize;
void pdx_cam_step_sink(void (*send)(void *, const char *, unsigned), void *peer);
int  sony_shared_config_lock(void);
void sony_shared_config_unlock(void);
int  sony_shared_vote(unsigned client, const char *resource, unsigned mode, unsigned microvolts, bool enabled);
int  sony_shared_bcm_vote(unsigned client, const char *resource, uint64_t average_kbps, uint64_t peak_kbps);
int  sony_shared_arc_vote(unsigned client, const char *resource, unsigned corner, bool enabled);
int  sony_shared_gcc_update(uint32_t offset, uint32_t clear, uint32_t set);
int  sony_shared_peek(const char *name, unsigned offset, uint32_t *value);
extern volatile uint32_t sony_rpmh_fault[8];      // c32, pdxcam/SonyRpmh.c
int  sony_shared_arc_voted(const char *name, uint32_t *index);
int  sony_shared_rail_state(const char *name, uint32_t *millivolts, uint32_t *enabled);
int  sony_shared_vote_room(uint32_t *arcs_used, uint32_t *bcms_used);
int  sony_shared_cmd_db(const char *name, uint32_t *address);
unsigned pdx_cam_hw_ctl(const char *args, char *out, unsigned size);
// PdxCamLiveService.cpp: its classes are registered by running its static initializer, taken out of __mod_init_func by the build
void pdx_cam_live_static_init(void) __asm__("__GLOBAL__sub_I_PdxCamLiveService.cpp") __attribute__((weak_import));
int  pdx_cam_live_service_start(void) __attribute__((weak_import));
extern kmod_info_t g_kernel_kmod_info;
int  pdx_cam_live_publish(void);
int  pdx_cam_live_call(const void *who, uint32_t selector, uint64_t a, uint64_t b, void *out);
IOBufferMemoryDescriptor *pdx_cam_live_memory(void);
}

namespace {

// Votes are kept per resource and client. The fingerprint code also uses 7, but only for "bob1", which this file cannot name.
constexpr unsigned kClient = 7U;

struct Window {
    uint64_t base, bytes;
    IOMemoryMap *map;
    volatile uint32_t *words;
};
Window gWin[] = {
    {PDX_CAM_GCC_PHYS, 0x80000U, nullptr, nullptr},
    {PDX_CAM_CAMCC_PHYS, PDX_CAM_CAMCC_SIZE, nullptr, nullptr},
    {PDX_CAM_CCI1_PHYS, PDX_CAM_CCI_SIZE, nullptr, nullptr},
    {PDX_CAM_I2CHUB0_SE2_PHYS, 0x1000U, nullptr, nullptr},
    {PDX_TLMM_CTL(20U), 0x2000U, nullptr, nullptr},
    {PDX_TLMM_CTL(102U), 0x2000U, nullptr, nullptr},
    {PDX_TLMM_CTL(114U), 0x2000U, nullptr, nullptr},
    {PDX_TLMM_CTL(118U), 0x2000U, nullptr, nullptr},
    {PDX_TLMM_CTL(208U), 0x2000U, nullptr, nullptr},
    {PDX_CAM_CPAS_PHYS, PDX_CAM_CPAS_SIZE, nullptr, nullptr},
    {PDX_CAM_CAMNOC_PHYS, 0xb000U, nullptr, nullptr},
    {PDX_CAM_CSID_LITE0_PHYS, 0x3000U, nullptr, nullptr},
    {PDX_CAM_CSIPHY3_PHYS, PDX_CAM_CSIPHY_SIZE, nullptr, nullptr},
    {PDX_CAM_CCI0_PHYS, PDX_CAM_CCI_SIZE, nullptr, nullptr},
    {PDX_TLMM_CTL(72U), 0x2000U, nullptr, nullptr},
    {PDX_TLMM_CTL(100U), 0x2000U, nullptr, nullptr},
    {PDX_TLMM_CTL(110U), 0x4000U, nullptr, nullptr},
    {PDX_TLMM_CTL(116U), 0x2000U, nullptr, nullptr},
    {PDX_CAM_CSIPHY0_PHYS, PDX_CAM_CSIPHY_SIZE, nullptr, nullptr},
    {PDX_CAM_CSIPHY1_PHYS, PDX_CAM_CSIPHY_SIZE, nullptr, nullptr},
    {PDX_CAM_CSIPHY2_PHYS, PDX_CAM_CSIPHY_SIZE, nullptr, nullptr},
    // SPMI arbiter: core, owner table, read channels, write channels (used through BootResetCore.h only)
    {0x0c400000ULL, 0x3000U, nullptr, nullptr},
    {0x0c42d000ULL, 0x4000U, nullptr, nullptr},
    {0x0c440000ULL, 0x80000U, nullptr, nullptr},
    {0x0c500000ULL, 0x400000U, nullptr, nullptr},
    {PDX_CAM_APPS_SMMU_PHYS, PDX_CAM_APPS_SMMU_SIZE, nullptr, nullptr},     // through opSmmu* only
};
enum {kSpmiCore = 21, kSpmiCnfg, kSpmiObs, kSpmiChnl, kSmmu};

IOLock *gLock;
PdxCamHw gHw;
PdxRController gRear;
// Read only while holding the camera lock. No factory data in command payloads.
static const PdxRCal *gRearCalibration[2] = {};
// Boot-time owner registration. Both descriptor and context must outlive the driver.
extern "C" int pdx_camera_rear_register(const PdxRCal *c);
extern "C" int pdx_camera_rear_register(const PdxRCal *c) {
    if (!c || (c->sensor != 888 && c->sensor != 650) || !c->attest) return -PDX_CAM_EINVAL;
    if (pdxRCanAct(c->sensor, PDXR_AF, c)) return -PDX_CAM_EPERM;
    const PdxRCal *empty = nullptr;
    return __atomic_compare_exchange_n(&gRearCalibration[c->sensor == 650], &empty, c, false,
        __ATOMIC_RELEASE, __ATOMIC_RELAXED) ? 0 : -PDX_CAM_EBUSY;
}
bool gReady;
GeniI2c gI2c;
char *gOut;
unsigned gSize, gUsed;

volatile uint32_t *window(Window &w) {
    if (w.words) return w.words;
    IODeviceMemory *memory = IODeviceMemory::withRange(w.base, w.bytes);
    if (!memory) return nullptr;
    w.map = memory->map(kIOMapAnywhere | kIOMapInhibitCache);
    memory->release();
    if (w.map) w.words = reinterpret_cast<volatile uint32_t *>(w.map->getVirtualAddress());
    return w.words;
}

volatile uint32_t *reg(uint64_t pa) {
    for (unsigned i = 0; i < kSpmiCore; ++i) {
        Window &w = gWin[i];
        if (pa < w.base || pa >= w.base + w.bytes) continue;
        volatile uint32_t *base = window(w);
        return base ? base + (pa - w.base) / 4U : nullptr;
    }
    return nullptr;
}

// ---- c22: breadcrumbs (PdxCamCrumb.h). Only a REAR command turns them on; the front camera's accesses are not recorded.
#if PDX_DEV_DIAG
Window gCrumbWin = {PDX_CRUMB_PHYS, PDX_CRUMB_BYTES, nullptr, nullptr};
PdxCrumb gCrumb;
uint32_t gCrumbPrev[PDX_CRUMB_WORDS];       // what the boot before left
#endif
void (*gStepSend)(void *, const char *, unsigned);
void *gStepPeer;
uint32_t crumbNow() {
    uint64_t ticks = 0, ns = 0;
    clock_get_uptime(&ticks);
    absolutetime_to_nanoseconds(ticks, &ns);
    return static_cast<uint32_t>(ns / 1000U);
}
#if PDX_DEV_DIAG
int crumbOpen() {
    if (gCrumb.at) return 0;
    if (PDX_CRUMB_PHYS + PDX_CRUMB_BYTES > gPhysBase && PDX_CRUMB_PHYS < gPhysBase + gPhysSize) return -PDX_CAM_EPERM;  // memory this system manages
    volatile uint32_t *at = window(gCrumbWin);
    if (!at) return -PDX_CAM_ENOMEM;
    return pdxCrumbOpen(&gCrumb, at, gCrumbPrev) ? -PDX_CAM_EIO : 0;
}
inline void crumb(uint32_t kind, uint32_t address, uint32_t value) {
    if (gCrumb.on) pdxCrumbOp(&gCrumb, crumbNow(), kind, address, value);
}
#else
#define crumb(kind, address, value) ((void)0)
#endif
// Memory first, then the computer; the pause lets the line leave the phone before the step is taken.
// c45: the module memories of the main camera, read once per boot without being asked (autoCalibrate).
struct AutoCal { thread_t thread; unsigned started, state, step, ms, waits, again; int rc; } gAutoCal; // state: 1 waiting, 2 reading, 3 done, 4 failed: final
void opStep(void *, const char *name, uint32_t value) {
    const uint32_t t = crumbNow();
#if PDX_DEV_DIAG
    pdxCrumbStep(&gCrumb, t, name, value);
#endif
    if (gAutoCal.thread && current_thread() == gAutoCal.thread) return;    // the sink belongs to the 27027 thread
    if (!gStepSend || name[0] == '.') return;
    char line[64];
    const int n = snprintf(line, sizeof(line), "step %u %s %x\n", t, name, value);
    if (n > 0) gStepSend(gStepPeer, line, static_cast<unsigned>(n) < sizeof(line) ? static_cast<unsigned>(n) : sizeof(line) - 1U);
    IOSleep(3);
}
// ---- c22 end
int opRd(void *, uint64_t pa, uint32_t *value) {
    volatile uint32_t *r = reg(pa);
    if (!r) return -PDX_CAM_EINVAL;
    crumb(PDX_CRUMB_RD, static_cast<uint32_t>(pa), 0U);
    *value = *r;
    __asm__ volatile("dsb sy" ::: "memory");
    return 0;
}
int opWr(void *, uint64_t pa, uint32_t value) {
    volatile uint32_t *r = reg(pa);
    if (!r || pa < PDX_CAM_GCC_PHYS + 0x80000U) return -PDX_CAM_EINVAL;    // GCC only through its shared owner
    crumb(PDX_CRUMB_WR, static_cast<uint32_t>(pa), value);
    __asm__ volatile("dsb sy" ::: "memory");
    *r = value;
    __asm__ volatile("dsb sy" ::: "memory");
    return 0;
}
int opGcc(void *, uint32_t offset, uint32_t clear, uint32_t set) {crumb(PDX_CRUMB_GCC, offset, set); return -sony_shared_gcc_update(offset, clear, set);}
void opLog(void *, const char *format, ...) __attribute__((format(printf, 2, 3)));
int opVrm(void *, const char *name, uint32_t uv, int enable) {
    crumb(PDX_CRUMB_VOTE, pdxCrumbName(name), enable ? uv : 0U);
    int rc = 0;
    // c32: a release that failed may be sent again: it is the same absolute vote, and the shared code still counts this client as on.
    // Without it one bad release kept the camera shut until the reboot. Switching on is never repeated.
    for (unsigned n = 0; n < (enable ? 1U : 3U); ++n) {
        if (n) IOSleep(2);
        rc = sony_shared_vote(kClient, name, 7U, uv, enable != 0);
        if (n || rc) {
            const volatile uint32_t *f = sony_rpmh_fault;
            opLog(nullptr, "rpmh %s try %u rc=%d faults=%u stage=%u tcs=%u addr=%x st=%x cmd=%x polls=%u seen=%u\n", name, n + 1U, rc,
                  f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]);
        }
        if (!rc || rc == ETIMEDOUT) break;               // after a timeout the shared code refuses the rail for good
    }
    return -rc;
}
int opArc(void *, const char *name, uint32_t corner) {crumb(PDX_CRUMB_VOTE, pdxCrumbName(name), corner); return -sony_shared_arc_vote(kClient, name, corner, true);}
int opBcm(void *, const char *name, int enable) {
    crumb(PDX_CRUMB_VOTE, pdxCrumbName(name), static_cast<uint32_t>(enable));
    if (!strcmp(name, "MM1"))                                                // live.dts minimum peak; twice one RAW10 stream on average
        return -sony_shared_bcm_vote(kClient, name, 0U, enable ? 100U : 0U);
    const uint64_t kbps = enable ? 4U : 0U;                                 // rounds up to the smallest non-zero vote
    return -sony_shared_bcm_vote(kClient, name, kbps, kbps);
}
int opPeek(void *, const char *name, uint32_t offset, uint32_t *value) {return -sony_shared_peek(name, offset, value);}
int opVoted(void *, const char *name, uint32_t *index) {return -sony_shared_arc_voted(name, index);}

// The arbiter channel serving a PMIC peripheral: the first mapping, replaced by one this processor owns.
int spmiFind(uint32_t ppid, int *apid, int *owner) {
    volatile uint32_t *core = window(gWin[kSpmiCore]), *cnfg = window(gWin[kSpmiCnfg]), *obs = window(gWin[kSpmiObs]);
    if (!core || !cnfg || !obs) return -PDX_CAM_ENOMEM;
    const uint32_t version = core[0], count = core[BR_FEATURES / 4] & BR_FEATURES_APIDS_MASK;
    if (version < BR_VERSION_V7_MIN || version >= BR_VERSION_V8_MIN || !count || count > 1024U) return -PDX_CAM_ENODEV;
    *apid = -1;
    *owner = -1;
    for (uint32_t i = 0; i < count; ++i) {
        const uint32_t map = core[(BR_APID_MAP + 4U * i) / 4U];
        if (!map || ((map >> 8) & 0xfffU) != ppid) continue;
        const int o = static_cast<int>(cnfg[i] & 7U);
        if (*apid < 0 || o == 0) {*apid = static_cast<int>(i); *owner = o;}
    }
    return *apid < 0 ? -PDX_CAM_ENODEV : 0;
}
int opSpmiFind(void *, uint32_t ppid, int *apid, int *owner) {return spmiFind(ppid, apid, owner);}
int opSpmiRd(void *, uint32_t ppid, uint8_t at, uint8_t *value) {
    int apid, owner;
    int rc = spmiFind(ppid, &apid, &owner);
    if (rc) return rc;
    rc = sony_shared_config_lock();
    if (rc) return -rc;
    const br_arbiter arb = {gWin[kSpmiCore].words, gWin[kSpmiCnfg].words, 0};
    rc = br_read8(gWin[kSpmiObs].words, &arb, apid, at, value);
    sony_shared_config_unlock();
    return rc ? -PDX_CAM_EIO : 0;
}
int opSpmiWr(void *, uint32_t ppid, uint8_t at, uint8_t value) {
    int apid, owner;
    int rc = spmiFind(ppid, &apid, &owner);
    if (rc) return rc;
    if (owner != 0 || apid < 0 || apid >= 1024 || (ppid==0x1ee&&apid!=591)) return -PDX_CAM_EPERM;
    volatile uint32_t *channels = window(gWin[kSpmiChnl]);
    if (!channels) return -PDX_CAM_ENOMEM;
    rc = sony_shared_config_lock();
    if (rc) return -rc;
    crumb(PDX_CRUMB_SPMI, (ppid << 8) | at, value);
    rc = br_write8(channels, apid, at, value);
    sony_shared_config_unlock();
    return rc ? -PDX_CAM_EIO : 0;
}

uint32_t geniRd(void *, uint32_t at) {
    uint32_t v = 0;
    (void)opRd(nullptr, PDX_CAM_I2CHUB0_SE2_PHYS + at, &v);
    return v;
}
void geniWr(void *, uint32_t at, uint32_t value) {
    if (pdx_cam_check_mmio_write(PDX_CAM_I2CHUB0_SE2_PHYS + at) == 0) (void)opWr(nullptr, PDX_CAM_I2CHUB0_SE2_PHYS + at, value);
}
int opI2cOpen(void *) {
    const GeniIo io = {geniRd, geniWr, nullptr};
    uint32_t config = 0;
    return geni_i2c_prepare(&gI2c, &io, PDX_CAM_SLG51000_I2C_ADDR_7BIT, &config) ? -PDX_CAM_ENODEV : 0;
}
void opI2cClose(void *) {memset(&gI2c, 0, sizeof(gI2c));}

// Waits for the started transfer: 20 us polls, 20 ms per step of the cancel/abort ladder.
int i2cWait() {
    for (unsigned stage = 0; stage < 3U; ++stage) {
        for (unsigned i = 0; i < 1000U; ++i) {
            const int r = geni_i2c_poll(&gI2c);
            if (r == GeniDone) return 0;
            if (r == GeniFailed) return -PDX_CAM_EIO;
            IODelay(20);
        }
        if (geni_i2c_timeout(&gI2c) != GeniPending) break;
    }
    return -PDX_CAM_ETIMEDOUT;
}
int opI2cRd(void *, uint8_t slave, uint16_t at, uint8_t *value) {
    if (pdx_cam_check_i2chub_slave(slave) != 0 || !gI2c.io.read) return -PDX_CAM_EPERM;
    const uint8_t bytes[2] = {static_cast<uint8_t>(at >> 8), static_cast<uint8_t>(at)};
    if (geni_i2c_start_read_bytes(&gI2c, bytes, 2, 1)) return -PDX_CAM_EBUSY;
    const int rc = i2cWait();
    if (rc) opLog(nullptr, "i2c rd %04x rc=%d err=%u irq=%x ", at, rc, gI2c.error, gI2c.error_status);
    else *value = gI2c.data;
    return rc;
}
int opI2cWr(void *, uint8_t slave, uint16_t at, uint8_t value) {
    if (pdx_cam_check_i2chub_slave(slave) != 0 || pdx_cam_check_slg_write(at) != 0 || !gI2c.io.read) return -PDX_CAM_EPERM;
    const uint8_t bytes[3] = {static_cast<uint8_t>(at >> 8), static_cast<uint8_t>(at), value};
    crumb(PDX_CRUMB_I2C, at, value);
    if (geni_i2c_start_write_bytes(&gI2c, bytes, 3)) return -PDX_CAM_EBUSY;
    const int rc = i2cWait();
    if (rc) opLog(nullptr, "i2c wr %04x rc=%d err=%u irq=%x ", at, rc, gI2c.error, gI2c.error_status);
    return rc;
}

void opDelay(void *, uint32_t us) {
    if (us >= 1000U) IOSleep((us + 999U) / 1000U); else if (us) IODelay(us);
}
void opLog(void *, const char *format, ...) {
    if (!gOut || gUsed + 1U >= gSize) return;
    va_list args;
    va_start(args, format);
    const int n = vsnprintf(gOut + gUsed, gSize - gUsed, format, args);
    va_end(args);
    if (n > 0) gUsed = gUsed + static_cast<unsigned>(n) < gSize ? gUsed + static_cast<unsigned>(n) : gSize - 1U;
}

uint64_t opNow(void *) {
    uint64_t ticks = 0, ns = 0;
    clock_get_uptime(&ticks);
    absolutetime_to_nanoseconds(ticks, &ns);
    return ns / 1000U;
}

int opRail(void *, const char *name, uint32_t *mv, uint32_t *on) {return -sony_shared_rail_state(name, mv, on);}
int opRoom(void *, uint32_t *arcs, uint32_t *bcms) {return -sony_shared_vote_room(arcs, bcms);}
int opCmdDb(void *, const char *name, uint32_t *address) {return -sony_shared_cmd_db(name, address);}

int opSmmuRd(void *, uint32_t offset, uint32_t *value) {
    volatile uint32_t *base = window(gWin[kSmmu]);
    if (!base || (offset & 3U) || offset >= PDX_CAM_APPS_SMMU_SIZE) return -PDX_CAM_EINVAL;
    crumb(PDX_CRUMB_SMRD, offset, 0U);
    *value = base[offset / 4U];
    __asm__ volatile("dsb sy" ::: "memory");
    return 0;
}
int opSmmuWr(void *, uint32_t offset, uint32_t value) {
    volatile uint32_t *base = window(gWin[kSmmu]);
    if (!base || (offset & 3U) || offset < 0x800U || offset >= PDX_CAM_APPS_SMMU_SIZE) return -PDX_CAM_EINVAL;
    crumb(PDX_CRUMB_SMWR, offset, value);
    __asm__ volatile("dsb sy" ::: "memory");
    base[offset / 4U] = value;
    __asm__ volatile("dsb sy\n\tisb" ::: "memory");
    return 0;
}
int opSmmuLock(void *, int take) {
    if (!sm8550_apps_smmu_lock || !sm8550_apps_smmu_unlock) return -PDX_CAM_ENODEV;     // never without the shared lock
    if (take) return sm8550_apps_smmu_lock() ? 0 : -PDX_CAM_ENOMEM;
    sm8550_apps_smmu_unlock();
    return 0;
}

// The frame buffer and the page tables: wired, allocated on first use, never released.
IOBufferMemoryDescriptor *gMem[2];
int opMem(void *, unsigned which, uint8_t **bytes, uint32_t *length) {
    static const uint32_t sizes[2] = {PDX_QUAD_BYTES, 36U * 4096U};
    if (which > 1U) return -PDX_CAM_EINVAL;
    if (!__atomic_load_n(&gMem[which], __ATOMIC_ACQUIRE)) {
        // c17: the frame buffer is also mapped, read only, by the process that converts it.
        IOBufferMemoryDescriptor *m = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,
            static_cast<IOOptionBits>(kIODirectionInOut) | static_cast<IOOptionBits>(kIOMemoryMapperNone) |
            (which == PDX_CAM_MEM_FRAME ? static_cast<IOOptionBits>(kIOMemoryKernelUserShared) : 0U), sizes[which], PAGE_SIZE);
        if (!m) return -PDX_CAM_ENOMEM;
        if (m->prepare(kIODirectionInOut) != kIOReturnSuccess || !m->getBytesNoCopy() || (reinterpret_cast<uintptr_t>(m->getBytesNoCopy()) & 4095U)) {
            m->release();
            return -PDX_CAM_ENOMEM;
        }
        bzero(m->getBytesNoCopy(), sizes[which]);
        IOBufferMemoryDescriptor *none = nullptr;
        if (!__atomic_compare_exchange_n(&gMem[which], &none, m, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {     // the other thread's won
            m->complete();
            m->release();
        }
    }
    *bytes = static_cast<uint8_t *>(gMem[which]->getBytesNoCopy());
    *length = sizes[which];
    return 0;
}
int opMemPa(void *, unsigned which, uint32_t page, uint64_t *pa) {
    if (which > 1U || !gMem[which] || static_cast<uint64_t>(page) * 4096U >= gMem[which]->getLength()) return -PDX_CAM_EINVAL;
    IOByteCount length = 0;
    *pa = gMem[which]->getPhysicalSegment(static_cast<IOByteCount>(page) * 4096U, &length, kIOMemoryMapperNone);
    return *pa && length >= 4096U ? 0 : -PDX_CAM_EIO;
}
void opMemSync(void *, unsigned which, uint32_t offset, uint32_t length) {
    if (which > 1U || !gMem[which]) return;
    const uintptr_t base = reinterpret_cast<uintptr_t>(gMem[which]->getBytesNoCopy());
    __asm__ volatile("dsb sy" ::: "memory");
    for (uintptr_t at = (base + offset) & ~static_cast<uintptr_t>(63U); at < base + offset + length; at += 64U)
        __asm__ volatile("dc civac, %0" :: "r"(at) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");
}

IOBufferMemoryDescriptor *gRearMem[2];
int rearMem(void *, unsigned which, uint8_t **bytes, uint32_t *length) {
    static const uint32_t sizes[2] = {65462272U, 36U * 4096U};
    if (which > 1U) return -PDX_CAM_EINVAL;
    if (!__atomic_load_n(&gRearMem[which], __ATOMIC_ACQUIRE)) {
        // Private rear ring, pinned until reboot. No live-service mapping.
        IOBufferMemoryDescriptor *m = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,
            static_cast<IOOptionBits>(kIODirectionInOut) | static_cast<IOOptionBits>(kIOMemoryMapperNone) |
            0U, sizes[which], PAGE_SIZE);
        if (!m) return -PDX_CAM_ENOMEM;
        if (m->prepare(kIODirectionInOut) != kIOReturnSuccess) {
            m->release();
            return -PDX_CAM_ENOMEM;
        }
        if (!m->getBytesNoCopy() || (reinterpret_cast<uintptr_t>(m->getBytesNoCopy()) & 4095U)) {
            m->complete();
            m->release();
            return -PDX_CAM_ENOMEM;
        }
        bzero(m->getBytesNoCopy(), sizes[which]);
        IOBufferMemoryDescriptor *none = nullptr;
        if (!__atomic_compare_exchange_n(&gRearMem[which], &none, m, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {     // the other thread's won
            m->complete();
            m->release();
        }
    }
    *bytes = static_cast<uint8_t *>(gRearMem[which]->getBytesNoCopy());
    *length = sizes[which];
    return 0;
}
int rearMemPa(void *, unsigned which, uint32_t page, uint64_t *pa) {
    if (which > 1U || !gRearMem[which] || static_cast<uint64_t>(page) * 4096U >= gRearMem[which]->getLength()) return -PDX_CAM_EINVAL;
    IOByteCount length = 0;
    *pa = gRearMem[which]->getPhysicalSegment(static_cast<IOByteCount>(page) * 4096U, &length, kIOMemoryMapperNone);
    return *pa && length >= 4096U ? 0 : -PDX_CAM_EIO;
}
void rearMemSync(void *, unsigned which, uint32_t offset, uint32_t length) {
    if (which > 1U || !gRearMem[which] || offset > gRearMem[which]->getLength() ||
        length > gRearMem[which]->getLength() - offset) return;
    const uintptr_t base = reinterpret_cast<uintptr_t>(gRearMem[which]->getBytesNoCopy());
    __asm__ volatile("dsb sy" ::: "memory");
    for (uintptr_t at = (base + offset) & ~static_cast<uintptr_t>(63U); at < base + offset + length; at += 64U)
        __asm__ volatile("dc civac, %0" :: "r"(at) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");
}

const PdxCamHwOps kOps = {
    nullptr, opRd, opWr, opGcc, opVrm, opArc, opBcm, opPeek, opVoted, opSpmiFind, opSpmiRd, opSpmiWr,
    opI2cOpen, opI2cClose, opI2cRd, opI2cWr, opDelay,
    opRail, opRoom, opCmdDb, opSmmuRd, opSmmuWr, opSmmuLock, opMem, opMemPa, opMemSync, opLog, opNow, opStep,
};

// The record of the boot before, this boot's, and live.dts pmic-pon-log (PMK8550 memory 0x7400 and 0x7500). Reads only, but for emptying the record
// on its first use in a boot, when the old one has been copied out.
#if PDX_DEV_DIAG
int crumbReport() {
    const int rc = crumbOpen();
    opLog(nullptr, "crumb open=%d phys=%llx..%llx\n", rc, static_cast<unsigned long long>(gPhysBase), static_cast<unsigned long long>(gPhysBase + gPhysSize));
    if (!rc) {
        (void)pdxCrumbReport(gCrumbPrev, "previous", 48U, opLog, nullptr);
        static uint32_t now[PDX_CRUMB_WORDS];
        for (uint32_t i = 0; i < PDX_CRUMB_WORDS; ++i) now[i] = gCrumb.at[i];
        (void)pdxCrumbReport(now, "current", 16U, opLog, nullptr);
    }
    for (uint32_t ppid = 0x074U; ppid <= 0x075U; ++ppid) {
        opLog(nullptr, "pon%03x", ppid);
        int bad = 0;
        for (unsigned at = 0x40U; at < 0x100U && !bad; ++at) {
            uint8_t v = 0;
            bad = opSpmiRd(nullptr, ppid, static_cast<uint8_t>(at), &v);
            opLog(nullptr, at % 4U ? "%02x" : " %02x", v);
        }
        opLog(nullptr, " rc=%d\n", bad);
    }
    return rc;
}
#endif

IOLock *lock() {
    IOLock *current = __atomic_load_n(&gLock, __ATOMIC_ACQUIRE);
    if (current) return current;
    IOLock *fresh = IOLockAlloc();
    if (!fresh) return nullptr;
    if (__atomic_compare_exchange_n(&gLock, &current, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return fresh;
    IOLockFree(fresh);
    return current;
}

bool word(const char *&p, const char *want) {
    while (*p == ' ') ++p;
    const size_t n = strlen(want);
    if (strncmp(p, want, n) != 0 || (p[n] != 0 && p[n] != ' ' && p[n] != '\n' && p[n] != '\r')) return false;
    p += n;
    return true;
}

// One piece of the last good frame. 21504 bytes make 28672 characters, which fit the 32 KiB reply with the verdict line.
constexpr uint32_t kDumpBytes = 21504U;
// c18: the last rear frame, once everything is off again. Set only after a clean power-down.
uint32_t gRearDumpAt, gRearDumpBytes;
bool gLiveDump;
// c23: shared by DUMP, RDUMP and RCAL.
int emit(const uint8_t *frame, uint32_t offset, uint32_t length) {
    uint32_t sum = 2166136261U;
    for (uint32_t i = 0; i < length; ++i) sum = (sum ^ frame[offset + i]) * 16777619U;
    opLog(nullptr, "DUMP off=%u len=%u fnv=%08x\n", offset, length, sum);
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (uint32_t i = 0; i < length; i += 3U) {
        const uint8_t *s = frame + offset + i;
        const uint32_t left = length - i;
        const uint32_t v = (static_cast<uint32_t>(s[0]) << 16) | (left > 1U ? static_cast<uint32_t>(s[1]) << 8 : 0U) | (left > 2U ? s[2] : 0U);
        gOut[gUsed++] = digits[v >> 18];
        gOut[gUsed++] = digits[(v >> 12) & 63U];
        gOut[gUsed++] = left > 1U ? digits[(v >> 6) & 63U] : '=';
        gOut[gUsed++] = left > 2U ? digits[v & 63U] : '=';
    }
    gOut[gUsed] = 0;
    return 0;
}

int calDump(const char *p) {
    uint32_t offset = 0;
    while (*p == ' ') ++p;
    if (*p < '0' || *p > '9') return -PDX_CAM_EINVAL;
    for (; *p >= '0' && *p <= '9'; ++p) {
        offset = offset * 10U + static_cast<uint32_t>(*p - '0');
        if (offset >= sizeof gRear.bus.cal) return -PDX_CAM_EINVAL;
    }
    if (offset % 3U || gRear.bus.calBytes != sizeof gRear.bus.cal) return -PDX_CAM_EAGAIN;
    if (gSize < 32768U) return -PDX_CAM_ENOSPC;
    const uint32_t left = static_cast<uint32_t>(sizeof gRear.bus.cal) - offset;
    return emit(gRear.bus.cal, offset, left < kDumpBytes ? left : kDumpBytes);
}

int dump(const char *p, bool rear) {
    const uint32_t limit = rear ? gRearDumpBytes : PDX_CAM_FRAME_BYTES;
    uint32_t offset = 0, total = 0;
    uint8_t *frame = nullptr;
    while (*p == ' ') ++p;
    if (*p < '0' || *p > '9') return -PDX_CAM_EINVAL;
    for (; *p >= '0' && *p <= '9'; ++p) {
        offset = offset * 10U + static_cast<uint32_t>(*p - '0');
        if (offset >= limit) return -PDX_CAM_EINVAL;
    }
    if (offset % 3U || !(rear ? gRearDumpBytes != 0U : gHw.st.frame_valid != 0U) || gHw.st.stuck) return -PDX_CAM_EAGAIN;
    if (gSize < 32768U) return -PDX_CAM_ENOSPC;
    const int rc = (rear && !gLiveDump ? rearMem : opMem)(nullptr, PDX_CAM_MEM_FRAME, &frame, &total);
    if (rc) return rc;
    if (rear && (gRearDumpAt > total || limit > total - gRearDumpAt)) return -PDX_CAM_EINVAL;
    uint32_t length = limit - offset;
    if (length > kDumpBytes) length = kDumpBytes;
    frame += rear ? gRearDumpAt : gHw.st.show * PDX_CAM_SLOT_BYTES;
    return emit(frame, offset, length);
}

// ---- c17: the live session. The worker holds gLock from start to stop; gLiveLock only guards the session's own fields.
IOLock *gLiveLock,*gFlashLock;
PdxCamLive gLive;
char gLiveLog[8192];
unsigned gLiveUsed;             // while gOut is gLiveLog, gUsed counts
const char gCtlOwner = 0;       // the 27027 self test's identity

uint64_t liveNow(void *) {return opNow(nullptr) / 1000U;}
void liveLock(void *) {IOLockLock(gLiveLock);}
void liveUnlock(void *) {IOLockUnlock(gLiveLock);}
void liveWake(void *) {IOLockWakeup(gLiveLock, &gLive, false);}
void liveWait(void *, uint32_t ms) {
    uint64_t deadline = 0;
    clock_interval_to_deadline(ms ? ms : 1U, kMillisecondScale, &deadline);
    (void)IOLockSleepDeadline(gLiveLock, &gLive, deadline, THREAD_UNINT);
}
bool tryHw(uint32_t ms) {
    IOLock *l = lock();
    if (!l) return false;
    for (uint32_t waited = 0;; waited += 5U) {
        if (IOLockTryLock(l)) return true;
        if (waited >= ms) return false;
        IOSleep(5);
    }
}
int liveHwTake(void *, uint32_t ms) {
    // c45: one step of autoCalibrate takes up to 7.2 s; the app gives up after three refusals, so it waits for the step instead.
    if (__atomic_load_n(&gAutoCal.state, __ATOMIC_ACQUIRE) == 2U && ms < 9000U) ms = 9000U;
    if (!tryHw(ms)) return -PDX_CAM_EBUSY;
    if (!gReady) {pdx_cam_hw_init(&gHw, &kOps); gReady = true;}
    if (pdxRBusy(&gRear)) { IOLockUnlock(gLock); return -PDX_CAM_EBUSY; }
    gHw.ops.step = nullptr; // Diagnostic sink belongs to a separate command.
    if(gLiveDump||(gLive.route&3u)==PDX_MAIN888){gRearDumpBytes=0;gLiveDump=false;}
    gLiveLog[0] = 0;
    gUsed = 0;
    gSize = sizeof(gLiveLog);
    gOut = gLiveLog;
    return 0;
}
static void wireEnd();
void liveHwGive(void *) {
    wireEnd();
    gHw.ops.step = opStep;
    if((gLive.route&3u)==PDX_MAIN888 && gLive.owner==&gCtlOwner && gLive.produced &&
       gRear.bus.current.frame && gHw.st.show<PDX_CAM_SLOTS &&
       gHw.st.guard_ok && !gHw.st.stuck && !pdxRBusy(&gRear) && pdx_cam_hw_all_off(&gHw)){
        const PdxGeometry d=pdxGeometry(PDX_MAIN888);
        gLiveDump=true; gRearDumpAt=gHw.st.show*d.slot; gRearDumpBytes=d.bytes;
    }
    gLiveUsed = gUsed;
    gOut = nullptr;
    IOLockUnlock(gLock);
}
PdxCamHw *liveHw(void *) {return &gHw;}
void liveThread(void *, wait_result_t) {
    pdx_live_worker(&gLive);
    thread_terminate(current_thread());
}
int liveSpawn(void *) {
    thread_t thread = nullptr;
    if (kernel_thread_start(liveThread, nullptr, &thread) != KERN_SUCCESS) return -PDX_CAM_ENOMEM;
    thread_deallocate(thread);
    return 0;
}
const PdxCamLiveSys kLiveSys = {nullptr, liveLock, liveUnlock, liveWait, liveWake, liveSpawn, liveHwTake, liveHwGive, liveNow, liveHw};

uint32_t gPublished;            // 0 nothing, 1 under way, 2 classes registered, 3 published, 4 the classes could not be registered: final
// 0: not yet, 1: under way, 2: ready
uint32_t gLiveInit;
bool liveReady() {
    for (;;) {
        uint32_t state = __atomic_load_n(&gLiveInit, __ATOMIC_ACQUIRE);
        if (state == 2U) return true;
        if (state == 0U && __atomic_compare_exchange_n(&gLiveInit, &state, 1U, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            if(!gFlashLock)gFlashLock=IOLockAlloc();
            gLiveLock = IOLockAlloc();
            if (gLiveLock) {pdx_live_init(&gLive, &kLiveSys); gLive.rear=&gRear; gLive.enc=pdx_vpu_off()?PDX_ENC_DEFAULT:0u; gLive.isp=7u; gLive.photo=1u; /* c40: CAMHW ISP 3 1 (P3, HDR+/SR) and CAMHW PHOTO 1: the HEIC encoder is software and took 10-50 s after a boot */}
            __atomic_store_n(&gLiveInit, gLiveLock ? 2U : 0U, __ATOMIC_RELEASE);
            return gLiveLock != nullptr;
        }
        IOSleep(1);
    }
}

unsigned number(const char *&p, unsigned most) {
    unsigned n = 0;
    while (*p == ' ') ++p;
    for (; *p >= '0' && *p <= '9'; ++p) {n = n * 10U + static_cast<unsigned>(*p - '0'); if (n > most) n = most;}
    return n;
}
unsigned liveReport(char *out, unsigned size, int rc, const char *note) {
    PdxCamLiveStatus s;
    static const char *const names[4] = {"off", "starting", "running", "stopping"};
    pdx_live_status(&gLive, nullptr, &s);
    int n = snprintf(out, size, "%s CAMHW LIVE rc=%d state=%s last=%d stuck=%u produced=%u taken=%u dropped=%u sessions=%u flip=%u lens=%u cleanup=%u all_off=%u published=%u photo=%u enc=0x%x isp=0x%x %s\n", rc ? "ERR" : "OK", rc,
                     names[s.state & 3U], s.last_rc, s.stuck, s.produced, s.taken, s.dropped, s.sessions, s.flip & 3U, s.lens, s.cleanup, s.all_off, __atomic_load_n(&gPublished, __ATOMIC_ACQUIRE), s.flip >> 8 & 1U, s.flip >> PDX_ENC_SHIFT & PDX_ENC_MASK, s.flip >> PDX_ISP_SHIFT, note);
    unsigned used = n > 0 ? (static_cast<unsigned>(n) < size ? static_cast<unsigned>(n) : size - 1U) : 0U;
    // c30: the frame loop's own counts. The loop never waits for this reader; after the session the last ones stay.
    if (__atomic_load_n(&gReady, __ATOMIC_ACQUIRE) && used < size - 1U) {
        const PdxCamDiag &d = gHw.diag;
#define V(f) __atomic_load_n(&d.f, __ATOMIC_RELAXED)
        const uint32_t ends = V(ends), looks = V(looks);
        n = snprintf(out + used, size - used, "DIAG run=%u frames=%u late=%u skipped=%u addr_miss=%u gap_us=%u ae_writes=%u ends=%u span_us=%u late_same=%u late_open=%u late_race=%u saved=%u both=%u work_max=%u work_avg=%u mark_max=%u ae_max=%u look_max=%u looks=%u lines=%u fll=%u gain=%u bins=%u/%u/%u/%u/%u/%u/%u/%u\n",
                     V(run), V(frames), V(late), V(skipped), V(addr_miss), V(gap_us), V(ae_writes), ends, V(span_us), V(late_same), V(late_open), V(late_race), V(saved), V(both), V(work_max),
                     ends ? V(work_sum) / ends : 0U, V(mark_max), V(ae_max), V(look_max), looks, V(lines), V(fll), V(gain), V(bin[0]), V(bin[1]), V(bin[2]), V(bin[3]), V(bin[4]), V(bin[5]), V(bin[6]), V(bin[7]));
#undef V
        if (n > 0) used += static_cast<unsigned>(n) < size - used ? static_cast<unsigned>(n) : size - used - 1U;
    }
    // Read the log only with exclusive hardware ownership.
    IOLock *guard=lock();
    if(!guard||!IOLockTryLock(guard))return used;
    const unsigned length = static_cast<unsigned>(strnlen(gLiveLog, sizeof(gLiveLog) - 1U));
    const unsigned room = size - 1U - used, copy = length < room ? length : room;
    memcpy(out + used, gLiveLog, copy);
    IOLockUnlock(guard);
    out[used + copy] = 0;
    return used + copy;
}
unsigned liveCtl(const char *p, char *out, unsigned size, unsigned route=0) {
    if (!liveReady()) return static_cast<unsigned>(snprintf(out, size, "ERR CAMHW no memory\n"));
    PdxCamLiveStatus s;
    if (word(p, "STOP")) {
        IOLockLock(gLiveLock);
        const void *who = gLive.owner;
        IOLockUnlock(gLiveLock);
        return liveReport(out, size, who ? pdx_live_stop(&gLive, who, &s) : 0, "");
    }
    const unsigned want = number(p, 3600U), keep = number(p, 1000U);
    if (!want) return liveReport(out, size, 0, "");
    char note[160];
    note[0] = 0;
    unsigned got = 0, gap = 0, sum = 0;
    uint64_t first = 0, last = 0, sequence = 0;
    const uint64_t from = liveNow(nullptr);
    int rc = pdx_live_open(&gLive, route, &gCtlOwner, &s);
    if (rc) return liveReport(out, size, rc, "start refused");
    while (rc == 0 && got < want) {
        PdxCamLiveFrame f;
        rc = pdx_cam_live_call(&gCtlOwner, PDX_CAM_LIVE_TAKE, 100U, 0U, &f) ? -PDX_CAM_EINVAL : f.rc;
        if (rc == -PDX_CAM_EAGAIN) {
            rc = liveNow(nullptr) - from > 5000U + 200U * static_cast<uint64_t>(got) ? -PDX_CAM_ETIMEDOUT : 0;
            continue;
        }
        if (rc) break;
        if (!first) first = f.uptime_ns;
        else if (f.uptime_ns - last > static_cast<uint64_t>(gap) * 1000U) gap = static_cast<unsigned>((f.uptime_ns - last) / 1000U);
        if (f.sequence <= sequence) rc = -PDX_CAM_EIO;          // an old frame again
        last = f.uptime_ns;
        sequence = f.sequence;
        sum = f.mean;
        ++got;
        if (keep) IOSleep(keep);
        const int back = pdx_live_give(&gLive, &gCtlOwner, f.slot, f.sequence, &s);
        if (rc == 0) rc = back;
    }
    const uint64_t begun = liveNow(nullptr);
    const int down = pdx_live_stop(&gLive, &gCtlOwner, &s);
    if (rc == 0) rc = down ? down : s.last_rc;
    snprintf(note, sizeof(note), "got=%u/%u period=%u us gap=%u us mean=%u stop=%u ms", got, want, got > 1U ? static_cast<unsigned>((last - first) / 1000U / (got - 1U)) : 0U, gap, sum,
             static_cast<unsigned>(liveNow(nullptr) - begun));
    return liveReport(out, size, rc, note);
}

} // namespace
#include "PdxWireOwner.inc"

// One call of the live interface (PdxCamLiveAbi.h). Returns non-zero only for a malformed request; the result is in the reply's rc.
extern "C" int pdx_cam_live_call(const void *who, uint32_t selector, uint64_t a, uint64_t b, void *out) {
    if (!who || !out || !liveReady()) return -PDX_CAM_EINVAL;
    PdxCamLiveStatus *s = static_cast<PdxCamLiveStatus *>(out);
    if(selector==PDX_CAM_LIVE_WIRE)return wireReply(who,a,b,static_cast<WireReply*>(out));
    switch (selector) {
    case PDX_CAM_LIVE_STATUS: pdx_live_status(&gLive, who, s); return 0;
    case PDX_CAM_LIVE_START:
        if (a != PDX_CAM_LIVE_VERSION || b > 0x303u) return -PDX_CAM_EINVAL;
        (void)pdx_live_open(&gLive, static_cast<unsigned>(b), who, s);
        return 0;
    case PDX_CAM_LIVE_STOP: (void)pdx_live_stop(&gLive, who, s); return 0;
    case PDX_CAM_LIVE_TAKE: {
        PdxCamLiveFrame *f = static_cast<PdxCamLiveFrame *>(out);
        // The camera writes past the caches: what they still hold of this buffer's last use goes before anyone reads it.
        if ((a & 0xffffU) > PDX_CAM_LIVE_MAX_WAIT_MS || a >> 16 > PDX_LIVE_EV_STEPS + 1U) return -PDX_CAM_EINVAL;
        if (pdx_live_take(&gLive, who, static_cast<uint32_t>(a), f) == 0) opMemSync(nullptr, PDX_CAM_MEM_FRAME, f->offset, f->bytes);
        return 0;
    }
    case PDX_CAM_LIVE_GIVE:
        if (a >= PDX_CAM_SLOTS) return -PDX_CAM_EINVAL;
        (void)pdx_live_give(&gLive, who, static_cast<uint32_t>(a), b, s);
        return 0;
    default: return -PDX_CAM_EINVAL;
    }
}

// All buffers, retained for the caller; it must map them read only.
extern "C" IOBufferMemoryDescriptor *pdx_cam_live_memory(void) {
    uint8_t *bytes = nullptr;
    uint32_t length = 0;
    if (opMem(nullptr, PDX_CAM_MEM_FRAME, &bytes, &length) != 0) return nullptr;
    gMem[PDX_CAM_MEM_FRAME]->retain();
    return gMem[PDX_CAM_MEM_FRAME];
}

// c45: what tools/rear.py sent by hand after every boot, in the same order and through the same command, so every check of it holds. Nothing streams and
// no lens moves. The camera has priority: while a session runs the step waits. The first error that is not "busy" ends it; the lenses then stay unarmed.
static void autoCalibrate(void *, wait_result_t) {
    static const char *const steps[] = {"RO", "BUS", "REAR 888 1 1 0 0 0", "REAR 888 1 2 0 0 0", "REAR 888 1 3 0 0 0", "REAR 888 1 4 0 0 11", "REAR 888 1 4 0 0 15"};
    const unsigned size = 8192U;
    char *out = static_cast<char *>(IOMalloc(size));
    gAutoCal.thread = current_thread();
    __atomic_store_n(&gAutoCal.state, 1U, __ATOMIC_RELEASE);
    IOSleep(45000);
    const uint64_t from = liveNow(nullptr);
    int rc = out ? 0 : -PDX_CAM_ENOMEM;
    for (unsigned i = 0; rc == 0 && i < sizeof(steps) / sizeof(steps[0]) && !gRear.bus.inspected;) {
        IOLockLock(gLiveLock);
        const bool busy = gLive.state != PDX_CAM_LIVE_OFF || gLive.owner;
        IOLockUnlock(gLiveLock);
        if (busy) {gAutoCal.waits++; IOSleep(1000); continue;}
        gAutoCal.step = i + 1U;
        __atomic_store_n(&gAutoCal.state, 2U, __ATOMIC_RELEASE);
        out[0] = 0;
        const unsigned used = pdx_cam_hw_ctl(steps[i], out, size);
        out[used < size ? used : size - 1U] = 0;
        const char *verdict = strnstr(out, " CAMHW rc=", size);
        if (!verdict) {rc = -PDX_CAM_EIO; break;}
        const char *digit = verdict + 10;
        const bool minus = *digit == '-';
        if (minus) ++digit;
        rc = static_cast<int>(number(digit, 9999U));
        if (minus) rc = -rc;
        if (rc == -PDX_CAM_EBUSY && strnstr(out, "a live session has the camera", size)) {rc = 0; gAutoCal.waits++; IOSleep(1000); continue;}
        // The first access to the camera's supply chip after a boot is often not acknowledged (c10: cause unknown, the second one is). Once in all,
        // and only if everything the failed step had switched on is off again.
        if (rc == -PDX_CAM_EIO && !gAutoCal.again && strnstr(out, "cleanup=0 ", size) && strnstr(out, " all_off=1 blocked=0 undo_err=0 stuck=0", size)) {
            rc = 0; gAutoCal.again = i + 1U; IOSleep(50); continue;
        }
        ++i;
        IOSleep(20);                                            // a session that wants the camera gets it between two steps
    }
    if (rc == 0 && !gRear.bus.inspected) rc = -PDX_CAM_EIO;
    gAutoCal.rc = rc;
    gAutoCal.ms = static_cast<unsigned>(liveNow(nullptr) - from);
    __atomic_store_n(&gAutoCal.state, rc ? 4U : 3U, __ATOMIC_RELEASE);
    if (out) IOFree(out, size);
    gAutoCal.thread = nullptr;
    thread_terminate(current_thread());
}
static void autoCalibrateStart() {
    if (__atomic_exchange_n(&gAutoCal.started, 1U, __ATOMIC_ACQ_REL)) return;
    thread_t thread = nullptr;
    if (kernel_thread_start(autoCalibrate, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
    else gAutoCal.state = 4U;
}

// Registers the classes once and publishes the service. Called by the 27027 server when it starts and before each command until it has worked.
extern "C" int pdx_cam_live_publish(void) {
    if (!&pdx_cam_live_static_init || !&pdx_cam_live_service_start || !liveReady()) return -PDX_CAM_ENODEV;
    uint32_t was = __atomic_load_n(&gPublished, __ATOMIC_ACQUIRE);
    if (was == 3U) return 0;
    if (was == 1U || was == 4U || !__atomic_compare_exchange_n(&gPublished, &was, 1U, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return -PDX_CAM_EBUSY;
    if (was == 0U) {
        void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
        if (!handle) {
            (void)OSMetaClass::postModLoad(nullptr);    // the lock preModLoad may have left held (see PdxFpF1Probe.cpp)
            __atomic_store_n(&gPublished, 0U, __ATOMIC_RELEASE);
            return -PDX_CAM_ENOMEM;
        }
        pdx_cam_live_static_init();
        if (OSMetaClass::postModLoad(handle) != kOSReturnSuccess) {
            __atomic_store_n(&gPublished, 4U, __ATOMIC_RELEASE);
            return -PDX_CAM_EIO;
        }
    }
    const int rc = pdx_cam_live_service_start();
    __atomic_store_n(&gPublished, rc ? 2U : 3U, __ATOMIC_RELEASE);
    if (rc == 0) autoCalibrateStart();
    return rc;
}

// Where the named steps go while a command runs. Set and cleared by the 27027 server around each call, on its own thread.
extern "C" void pdx_cam_step_sink(void (*send)(void *, const char *, unsigned), void *peer) {
    gStepSend = nullptr;
    gStepPeer = peer;
    gStepSend = send;
}

extern "C" __attribute__((noinline)) unsigned pdx_cam_hw_ctl(const char *args, char *out, unsigned size) {
    if (!args || !out || size < 2U) return 0;
    out[0] = 0;
    const char *p = args;
    unsigned wire=wireCmd(p,out,size);
    if(wire)return wire;
    if (word(p, "LIVE")) return liveCtl(p, out, size);
    if (word(p, "RLIVE")) {
        if(!word(p,"IMX888"))return static_cast<unsigned>(snprintf(out,size,"ERR explicit IMX888 required\n"));
        return liveCtl(p,out,size,PDX_MAIN888|PDX_ALLOW_IMX888);
    }
    if (word(p, "PHOTO") && liveReady()) {     // c31: 0 as the client asks (HEIF), 1 JPEG. Read by UniXNUCam.dylib with every frame it gives back.
        while (*p == ' ') ++p;
        const bool good = *p == '0' || *p == '1';
        if (good) {IOLockLock(gLiveLock); gLive.photo = static_cast<uint32_t>(*p - '0'); IOLockUnlock(gLiveLock);}
        return liveReport(out, size, good ? 0 : -PDX_CAM_EINVAL, "");
    }
    if (word(p, "ENC") && liveReady()) {       // c33: the movie encoder, for the next recording. ENC 0: as the client asks.
        uint32_t enc = 0;
        const bool good = pdx_enc_parse(p, &enc) == 0;
        if (good) {IOLockLock(gLiveLock); gLive.enc = enc; IOLockUnlock(gLiveLock);}
        return liveReport(out, size, good ? 0 : -PDX_CAM_EINVAL, "");
    }
    if (word(p, "ISP") && liveReady()) {       // c34: how the pictures are made, from the next one on. PdxCamEnc.h
        uint32_t isp = 0;
        const bool good = pdx_isp_parse(p, &isp) == 0;
        if (good) {IOLockLock(gLiveLock); gLive.isp = isp; IOLockUnlock(gLiveLock);}
        return liveReport(out, size, good ? 0 : -PDX_CAM_EINVAL, "");
    }
    const unsigned orientation=word(p,"RFLIP")?2u:word(p,"UFLIP")?1u:word(p,"TFLIP")?3u:0u;
    if ((orientation || word(p, "FLIP")) && liveReady()) {
        while (*p == ' ') ++p;
        const bool good = *p >= '0' && *p <= '3';
        if (good) {IOLockLock(gLiveLock); (orientation?gLive.rear_flip[orientation-1]:gLive.flip) = static_cast<uint32_t>(*p - '0'); IOLockUnlock(gLiveLock);}
        return liveReport(out, size, good ? 0 : -PDX_CAM_EINVAL, "");
    }
    IOLock *l = lock();
    if (!l) return static_cast<unsigned>(snprintf(out, size, "ERR CAMHW no memory\n"));
    // Never waits for a session: it may last for hours. Commands come one at a time, so nothing else holds this lock for long.
    while (!IOLockTryLock(l)) {
        bool busy=false;
        if (__atomic_load_n(&gLiveInit, __ATOMIC_ACQUIRE)==2U){
            IOLockLock(gLiveLock);
            busy=gLive.state!=PDX_CAM_LIVE_OFF;
            IOLockUnlock(gLiveLock);
        }
        if (busy)
            return static_cast<unsigned>(snprintf(out, size, "ERR CAMHW rc=%d busy: a live session has the camera (CAMHW LIVE, CAMHW LIVE STOP)\n", -PDX_CAM_EBUSY));
        IOSleep(5);
    }
    if (!gReady) {pdx_cam_hw_init(&gHw, &kOps); gReady = true;}
    gOut = out;
    gSize = size;
    gUsed = 0;
    int rc = -PDX_CAM_EINVAL, level = 0, stage = -1;
#if PDX_DEV_DIAG
    if (word(p, "RDUMP")) rc = pdxRBusy(&gRear) ? -PDX_CAM_EBUSY : dump(p, true);
    else if (word(p, "RCAL")) rc = pdxRBusy(&gRear) ? -PDX_CAM_EBUSY : calDump(p);
    else if (word(p, "REAR")) {
#else
    if (word(p, "REAR") && gAutoCal.thread && current_thread() == gAutoCal.thread) {
#endif
        gLiveDump=false; gRearDumpBytes = 0;
#if PDX_DEV_DIAG
        const int crumbs = crumbOpen();      // without the record the steps still go to the computer
        pdxCrumbBegin(&gCrumb, p);
#endif
        gHw.ops.mem = rearMem; gHw.ops.mem_pa = rearMemPa; gHw.ops.mem_sync = rearMemSync;
        const char *which = p;
        while (*which == ' ') ++which;
        const PdxRCal *cal = __atomic_load_n(&gRearCalibration[*which == '6'], __ATOMIC_ACQUIRE);
        rc = pdxRDispatch(&gRear, &gHw, p, cal);
#if PDX_DEV_DIAG
        pdxCrumbEnd(&gCrumb, rc);
        opLog(nullptr, "crumb open=%d steps=%u ops=%u\n", crumbs, gCrumb.steps, gCrumb.ops);
#endif
        gHw.ops.mem = opMem; gHw.ops.mem_pa = opMemPa; gHw.ops.mem_sync = opMemSync;
        opLog(nullptr, "rear rc=%d slot=%u bytes=%u valid=%u cleanup=%d rx=%x rdi=%x done=%x rows=%u guard=%u\n",
              rc, gRear.slot, gRear.bytes, gRear.valid, gRear.cleanup, gHw.st.rx_status,
              gHw.st.rdi_status, gHw.st.buf_done, gHw.st.rows_ok, gHw.st.guard_ok);
        const PdxR &b = gRear.bus.current;
        const Pdx563 &u = gRear.uw;
        const bool wide = *which == '5';
        opLog(nullptr, "rear id=%04x csid=%x bus=%x rails=%u clocks=%x pass563=%x pass888=%x pass650=%x i2c_nack=%u phy", gHw.chip_id, gHw.st.csid_version,
              gHw.st.bus_version, wide ? u.rails : b.rails, wide ? u.clocks : b.clocks, u.passed, gRear.bus.passed[0], gRear.bus.passed[1], gHw.cci.nack_count);
        for (unsigned i = 0; i < (wide ? u.phy_words : b.phy_words); ++i) opLog(nullptr, " %x", wide ? u.phy_status[i] : b.phy_status[i]);
        opLog(nullptr, "\n");
        if (!gRear.cleanup && gHw.st.rows_ok && gHw.st.guard_ok && !pdxRBusy(&gRear)) {
            gRearDumpAt = wide ? 0U : b.offset;
            gRearDumpBytes = wide ? pdx563Layout(static_cast<int>(u.still)).bytes : pdxRLayout(b.p, b.still).bytes;
        }
        gHw.st.frame_valid = 0; // never authorize front DUMP against the private ring
#if PDX_DEV_DIAG
    } else if (word(p, "CRUMB")) rc = crumbReport();
#else
    }
#endif
    else if (pdxRBusy(&gRear)) rc = -PDX_CAM_EBUSY;
    else if (word(p, "RO")) rc = pdx_cam_hw_ro(&gHw);
    else if (word(p, "BUS")) rc = pdx_cam_hw_bus(&gHw);
#if PDX_DEV_DIAG
    else if (word(p, "PWR")) level = PDX_CAM_HW_LEVEL_POWER;
    else if (word(p, "CLK")) level = PDX_CAM_HW_LEVEL_CLOCK;
    else if (word(p, "CCI")) level = PDX_CAM_HW_LEVEL_CCI;
    else if (word(p, "ID")) level = PDX_CAM_HW_LEVEL_ID;
#endif
    else if (word(p, "STAT")) rc = 0;
    else if (word(p, "SMRO")) rc = pdx_cam_stream_ro(&gHw);
    else if (word(p, "SMBANK")) {
        int bank = 0, digits = 0;
        for (; *p == ' '; ++p) {}
        for (; *p >= '0' && *p <= '9' && digits < 3; ++p, ++digits) bank = bank * 10 + (*p - '0');
        rc = pdx_cam_stream_bank(&gHw, digits ? bank : -1);
    }
    else if (word(p, "SMSTEP")) rc = pdx_cam_stream_step(&gHw);
#if PDX_DEV_DIAG
    else if (word(p, "CLK24")) stage = PDX_CAM_ST_CLK24;
    else if (word(p, "SMAP")) stage = PDX_CAM_ST_SMAP;
    else if (word(p, "IFRST")) stage = PDX_CAM_ST_IFRST;
    else if (word(p, "PHY")) stage = PDX_CAM_ST_PHY;
    else if (word(p, "FRAME")) stage = PDX_CAM_ST_FRAME;
    else if (word(p, "IMAGE")) stage = PDX_CAM_ST_IMAGE;
    else if (word(p, "STREAM")) {
        unsigned n = 0, digits = 0;
        for (; *p == ' '; ++p) {}
        for (; *p >= '0' && *p <= '9' && digits < 4U; ++p, ++digits) n = n * 10U + static_cast<unsigned>(*p - '0');
        gHw.want_frames = n;
        stage = PDX_CAM_ST_STREAM;
    }
    else if (word(p, "DUMP")) rc = dump(p, false);
#endif
    else if (word(p, "OFF")) {rc = pdx_cam_stream_off(&gHw); if(!rc && liveReady())pdx_live_ack_off(&gLive,&gHw);}
    else opLog(nullptr, "usage: CAMHW RO|REAR s f l st b a|RDUMP <off>|RCAL <off>|CRUMB|BUS|PWR|CLK|CCI|ID [563]|STAT|SMRO|SMBANK [n]|SMSTEP|CLK24|SMAP|IFRST|PHY|FRAME|IMAGE|STREAM [n]|DUMP <off>|OFF|LIVE [n [ms]|STOP]|RLIVE IMX888 n [ms]|FLIP/RFLIP/UFLIP/TFLIP 0..3|PHOTO 0..1|ENC cavlc mbps usage cores slices p720 pool|ISP mode hdr scalar\n");
#if PDX_DEV_DIAG
    if (stage >= 0) rc = pdx_cam_stream_run(&gHw, stage);
    if (level) rc = pdx_cam_hw_run(&gHw, word(p, "563") ? PDX_CAM_MOD_IMX563_BACK_UWIDE : PDX_CAM_MOD_IMX663_FRONT, level);
#endif
    // The verdict must survive a full buffer.
    if (gSize > 160U && gUsed > gSize - 160U) gUsed = gSize - 160U;
    opLog(nullptr, "\n%s CAMHW rc=%d id=%04x cci=%x pass663=%x pass563=%x all_off=%d blocked=%u undo_err=%u stuck=%u frame=%u\n", rc ? "ERR" : "OK", rc,
          gHw.chip_id, gHw.cci_version, gHw.passed[PDX_CAM_MOD_IMX663_FRONT], gHw.passed[PDX_CAM_MOD_IMX563_BACK_UWIDE],
          pdx_cam_hw_all_off(&gHw), gHw.blocked, gHw.power.undo_error_count, gHw.st.stuck, gHw.st.frame_valid);
    const unsigned used = gUsed;
    gOut = nullptr;
    IOLockUnlock(l);
    return used;
}
