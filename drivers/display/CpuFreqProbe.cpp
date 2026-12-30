// SPDX-License-Identifier: BSD-2-Clause-Patent
// Default-off CPU frequency control for the SM8550 EPSS frequency domains and the EPSS L3. `cpufreq=<n>`:
//   1  read-only: report each domain's enable bit, current/requested level and its highest LUT entry
//   2  additionally request that highest non-turbo level in domain 0 (the boot CPU's cluster)
//   3  the same in every domain once it reads enabled, and the highest L3 level
//   4  mode 3's L3 vote, and a governor for the domains (below)
// Optional `cpufreq-cap=<MHz>`: mode 3 requests the highest non-turbo level at or below it (domains and L3).
// Register layout is the qcom-cpufreq-hw "epss" data of the pinned mainline tree (reg_enable 0x0, reg_domain_state 0x20,
// reg_dcvs_ctrl 0xb0, reg_freq_lut 0x100 with 4-byte rows, reg_perf_state 0x320, per-core perf_state rows +4*i for the
// policy's other CPUs when dcvs_ctrl bit 0 is set); the three domain windows come from the cpufreq@17d91000 node of
// sm8550.dtsi, their CPU counts from the cpus' qcom,freq-domain (3, 4, 1). The L3 is osm-l3.c "qcom,epss-l3" (the sm8550
// node interconnect@17d90000): REG_ENABLE 0x0, LUT 0x100 with 4-byte rows, vote EPSS_REG_L3_VOTE 0x90; only those three
// offsets are touched there. LUT row: bits 31:30 source, 18:16 core count (1 = turbo), 7:0 L value; an L value is a
// multiple of the 19.2 MHz bi_tcxo_div2 clock, source 0 is GPLL0/2.
// A cluster whose cores are all off reads enable 0 and state 0 (int-143 read at 7 s, before the secondary cores ran), so the
// probe maps the windows once and sheng_cpufreq_poll(), called every log round, votes each domain the first time it reads
// enabled and refreshes the row. Nothing here is validated on the device until a boot has shown it.
// Mode 4's governor runs every 16 ms: a CPU's busy share is 1 - its idle time over the window (sheng_cpu_idle_mach, a kernel helper
// over recount), a domain's the share of its busiest CPU. The domain gets the lowest LUT level at or above 1.25 x busy x its current
// frequency (schedutil's margin), the highest allowed level once a CPU is 90 % busy (a hispeed jump); it goes up at once and down only
// after 4 windows in a row that asked for less. Levels stay between `cpufreq-min=<MHz>` (default 0) and mode 3's highest
// non-turbo level (or the cap). The XNU CPU numbers follow the DTS cpu order: cpus 0-2 are the A510 cores (domain 0, the E cluster),
// cpus 3-6 the A715/A710 cores (domain 1), cpu 7 the X3 (domain 2).
// Touch boost: when the touch report count moves, the P domains (1, 2) hold their highest allowed level until
// `cpufreq-boost-ms=<ms>` (default 1000, 0 = off) after the last report, so an app launch or a scroll starts at full speed
// instead of ramping by 1.25x per window. Outside a boost the P domains stop at the lowest level at or above half their highest
// one, and go lower only after 12 windows in a row under 10 % busy.
// Frame floor: GPU submits (NativeAdreno's submit count) in 2 of the last 4 windows keep every domain at or above
// `cpufreq-frame-pct=<n>` (default 60) % of its highest level for `cpufreq-frame-ms=<ms>` (default 300, 0 = off), the E
// domain included: the render server also runs on the A510 cores (i566 profile: 23 % of backboardd's samples on cpus 0-2) and they
// sat at 307 MHz. i565 held the P domains at the top during frames and counted a domain's busy share as the sum of its CPUs: d1 then
// never left 2803 MHz (99 % busy), so both are gone; a touch still holds the P domains at the top.
// Throttle count: in a window where a domain's busiest CPU was at least half busy, its domain state (the frequency the hardware
// runs, which also drops while the whole cluster idles) under 80 % of the vote counts as a throttled window, with the lowest seen.
// Ramp count: over the last 10 s, per domain, the windows whose busiest CPU was at least 90 % busy (such a cluster is rarely all
// idle at the read), how many of them still ran under a vote below the highest level (the window before the jump), and the running
// frequency in them as a percentage of the vote. The first two say what the governor's reaction costs, the third what the firmware
// limit costs. macOS runs 56 to 61, 10 s rows at 95 % busy or more: the mean vote was 98.8 to 100 % of the highest level in all 146,
// while the hardware ran d1 under 80 % of its vote in 15 to 36 % of those windows (as low as 1171 MHz of 2803), d2 in 2 to 13 %
// and d0 in none. The limit grows with the time all clusters stay loaded (run56 d1: 3 % of the windows at 50 s, 60 % at 200 s).
#include <IOKit/IOService.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <pexpert/pexpert.h>
#include <kern/thread.h>
#include <mach/mach_time.h>

extern "C" {
char native_cpufreq_row[120];
volatile uint32_t native_cpufreq_stage;
// Mode 4, per domain over the last 10 s: level changes, mean MHz, mean busy % of the busiest CPU
volatile uint32_t native_cpufreq_gov[9];
// Mode 4: touch boosts started since boot
volatile uint32_t native_cpufreq_boosts;
// Mode 4: frame floors started, 16 ms windows spent in one
volatile uint32_t native_cpufreq_frame[2];
// Mode 4, per domain: busy windows (busiest CPU >= 50 %), throttled ones among them, lowest domain state (MHz) in a throttled one
volatile uint32_t native_cpufreq_throttle[9];
// Mode 4, per domain over the last 10 s: windows whose busiest CPU was at least 90 % busy, those of them voted below the highest level,
// the running frequency in them as a percentage of the vote
volatile uint32_t native_cpufreq_ramp[9];
// Mode 4, one record per 16 ms window while the diagnostic export holds a ring (BootDiagExport.c kernel.cpufreq.bin): the window's end
// (mach units), per domain the voted and the running frequency (MHz, the domain state register) and the busiest CPU's busy share (per
// mille), and flags (1 touch boost, 2 frame floor, 4 render burst). native_cpufreq_count counts every record; the ring keeps the last CpuFreqRing.
struct native_cpufreq_rec {uint64_t abs; uint16_t vote_mhz[3], state_mhz[3], busy_pm[3]; uint16_t flags; uint32_t reserved;};
struct native_cpufreq_rec *native_cpufreq_ring;
volatile uint32_t native_cpufreq_count;
extern volatile uint32_t native_adreno_method_stats[20][4] __attribute__((weak_import));
extern volatile uint64_t native_adreno_submit_us[8] __attribute__((weak_import));
extern volatile uint32_t native_hid_input_events[8] __attribute__((weak_import));
extern volatile uint32_t native_touch_hid_reports __attribute__((weak_import));
extern unsigned long gPhysBase;
uint64_t sheng_cpu_idle_mach(int cpu);
}
static_assert(sizeof(native_cpufreq_rec) == 32, "cpufreq record");
enum {kCpuFreqRing = 32768};   // BootDiagExport.c CpuFreqRing

#include "PdxIdlePace.h"
#include "PdxL3Policy.h"
extern "C" {
// Q1/Q2 L3 dynamic scaling telemetry (read-only): [0]=up, [1]=down, [2]=sleepDrops, [3]=wakeBoosts,
// [4]=curIdx, [5]=curMHz, [6]=initRetries, [7]=dynamicMode (1=dynamic, 0=static-max).
volatile uint32_t native_cpufreq_l3_stat[8];
}
extern "C" {
volatile uint32_t native_idle_enable = 1, native_idle_event;
volatile uint64_t native_idle_lit_until, native_idle_stat[PdxIdleRows][4];
void sheng_wifi_wake(void);
// The screen is on, or is about to be (power key): every worker goes back to its fast pace now.
void pdx_idle_wake(void) {
    uint64_t lit = 0;
    nanoseconds_to_absolutetime(kPdxIdleLitMs * 1000000ull, &lit);
    __atomic_store_n(&native_idle_lit_until, mach_absolute_time() + lit, __ATOMIC_RELEASE);
    thread_wakeup((event_t)&native_idle_event);
    sheng_wifi_wake();
}
}
namespace {
constexpr uint64_t kDomainBase[3] = {0x17d91000, 0x17d92000, 0x17d93000};
constexpr unsigned kDomainCpus[3] = {3, 4, 1};
constexpr uint64_t kL3Base = 0x17d90000;
constexpr uint64_t kWindowSize = 0x1000;
constexpr uint32_t kRegEnable = 0x0, kRegDomainState = 0x20, kRegDcvsCtrl = 0xb0, kRegFreqLut = 0x100, kRegPerfState = 0x320;
constexpr uint32_t kRegL3Vote = 0x90;
constexpr unsigned kLutEntries = 40;
constexpr uint32_t kXoKHz = 19200;        // bi_tcxo_div2
constexpr uint32_t kGpllHalfKHz = 300000; // GPLL0 600 MHz / CLK_HW_DIV 2

struct Window {
    IOMemoryMap *map;
    uintptr_t va;
    int voted;          // level written, -1 none
    uint32_t votedKHz;
    uint32_t preKHz;    // domain state the first time it read enabled, before the vote
};
Window gDomain[3], gL3;
unsigned gMode;
uint32_t gCapKHz;
IOLock *gLock;

uint32_t rd32(uintptr_t base, uint32_t reg) {return *reinterpret_cast<volatile uint32_t *>(base + reg);}
void wr32(uintptr_t base, uint32_t reg, uint32_t value) {
    *reinterpret_cast<volatile uint32_t *>(base + reg) = value;
    __asm__ volatile("dsb sy" ::: "memory");
}
uint32_t lutKHz(uint32_t row) {return (row >> 30) ? kXoKHz * (row & 0xff) : kGpllHalfKHz;}

// Highest non-turbo LUT level (at or below the cap when one is set); the table ends at two equal frequencies.
int pickLevel(uintptr_t va, bool turboMatters, uint32_t *khzOut, unsigned *rowsOut) {
    int best = -1; uint32_t bestKHz = 0, prev = 0; unsigned rows = 0;
    for (unsigned i = 0; i < kLutEntries; ++i) {
        uint32_t row = rd32(va, kRegFreqLut + i * 4);
        uint32_t khz = lutKHz(row);
        if (i > 0 && khz == prev) break;
        rows = i + 1;
        prev = khz;
        if (turboMatters && ((row >> 16) & 7) == 1) continue;
        if (gCapKHz && khz > gCapKHz) continue;
        if (khz >= bestKHz) {best = (int)i; bestKHz = khz;}
    }
    if (khzOut) *khzOut = bestKHz;
    if (rowsOut) *rowsOut = rows;
    return best;
}

bool mapWindow(Window &w, uint64_t base) {
    IODeviceMemory *memory = IODeviceMemory::withRange(base, kWindowSize);
    w.map = memory ? memory->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (memory) memory->release();
    w.va = w.map ? static_cast<uintptr_t>(w.map->getVirtualAddress()) : 0;
    w.voted = -1;
    return w.va != 0;
}

void voteDomain(unsigned d) {
    Window &w = gDomain[d];
    uint32_t khz = 0;
    int level = pickLevel(w.va, true, &khz, nullptr);
    if (level < 0) return;
    w.preKHz = (rd32(w.va, kRegDomainState) & 0xff) * kXoKHz;
    wr32(w.va, kRegPerfState, (uint32_t)level);
    if (rd32(w.va, kRegDcvsCtrl) & 1)
        for (unsigned c = 1; c < kDomainCpus[d]; ++c) wr32(w.va, kRegPerfState + c * 4, (uint32_t)level);
    w.voted = level;
    w.votedKHz = khz;
}

void voteL3() {
    uint32_t khz = 0;
    int level = pickLevel(gL3.va, false, &khz, nullptr);
    if (level < 0) return;
    wr32(gL3.va, kRegL3Vote, (uint32_t)level);
    gL3.voted = level;
    gL3.votedKHz = khz;
}

void refreshRow() {
    char *out = native_cpufreq_row;
    const size_t cap = sizeof(native_cpufreq_row);
    unsigned n = (unsigned)snprintf(out, cap, "CPUFREQ");
    for (unsigned d = 0; d < 3 && n < cap; ++d) {
        Window &w = gDomain[d];
        if (!w.va) {n += (unsigned)snprintf(out + n, cap - n, " d%u:nomap", d); continue;}
        uint32_t enable = rd32(w.va, kRegEnable) & 1, state = (rd32(w.va, kRegDomainState) & 0xff) * kXoKHz / 1000;
        if (w.voted >= 0)
            n += (unsigned)snprintf(out + n, cap - n, " d%u:e%u c%u v%d@%u pre%u", d, enable, state, w.voted, w.votedKHz / 1000,
                                    w.preKHz / 1000);
        else
            n += (unsigned)snprintf(out + n, cap - n, " d%u:e%u c%u p%u", d, enable, state, rd32(w.va, kRegPerfState));
    }
    if (n < cap) {
        if (!gL3.va) snprintf(out + n, cap - n, " L3:nomap");
        else if (gL3.voted >= 0) snprintf(out + n, cap - n, " L3:e%u v%d@%u", rd32(gL3.va, kRegEnable) & 1, gL3.voted, gL3.votedKHz / 1000);
        else snprintf(out + n, cap - n, " L3:e%u", rd32(gL3.va, kRegEnable) & 1);
    }
}

// Mode 4: the governor (see the header).
constexpr int kCpuDomain[] = {0, 0, 0, 1, 1, 1, 1, 2};
constexpr unsigned kCpus = sizeof kCpuDomain / sizeof kCpuDomain[0];
struct Levels {
    unsigned count;
    uint8_t index[kLutEntries];   // LUT rows in ascending frequency, non-turbo, within the floor and the cap
    uint32_t khz[kLutEntries];
};
Levels gLevels[3], gL3Levels;
PdxL3PolicyState gL3State;
uint32_t gFloorKHz;
unsigned gBoostMs, gFrameMs, gFramePct;
static const unsigned kRenderBoostMs = 120;

void buildLevels(unsigned d) {
    Levels &l = gLevels[d];
    l.count = 0;
    uint32_t prev = 0;
    for (unsigned i = 0; i < kLutEntries; ++i) {
        const uint32_t row = rd32(gDomain[d].va, kRegFreqLut + i * 4), khz = lutKHz(row);
        if (i > 0 && khz == prev) break;
        prev = khz;
        if (((row >> 16) & 7) == 1 || (gCapKHz && khz > gCapKHz)) continue;
        unsigned at = l.count;
        while (at > 0 && l.khz[at - 1] > khz) {l.khz[at] = l.khz[at - 1]; l.index[at] = l.index[at - 1]; --at;}
        l.khz[at] = khz; l.index[at] = (uint8_t)i; ++l.count;
    }
    // Drop the levels under the floor, keeping at least the highest.
    unsigned first = 0;
    while (first + 1 < l.count && l.khz[first] < gFloorKHz) ++first;
    for (unsigned i = first; i < l.count; ++i) {l.khz[i - first] = l.khz[i]; l.index[i - first] = l.index[i];}
    l.count -= first;
}

void setLevel(unsigned d, unsigned at) {
    Window &w = gDomain[d];
    const uint32_t level = gLevels[d].index[at];
    wr32(w.va, kRegPerfState, level);
    if (rd32(w.va, kRegDcvsCtrl) & 1)
        for (unsigned c = 1; c < kDomainCpus[d]; ++c) wr32(w.va, kRegPerfState + c * 4, level);
    w.voted = (int)level;
    w.votedKHz = gLevels[d].khz[at];
}

void buildL3Levels() {
    Levels &l = gL3Levels;
    l.count = 0;
    if (!gL3.va) return;
    uint32_t prev = 0;
    for (unsigned i = 0; i < kLutEntries; ++i) {
        const uint32_t row = rd32(gL3.va, kRegFreqLut + i * 4), khz = lutKHz(row);
        if (i > 0 && khz == prev) break;
        prev = khz;
        if (gCapKHz && khz > gCapKHz) continue;
        unsigned at = l.count;
        while (at > 0 && l.khz[at - 1] > khz) {l.khz[at] = l.khz[at - 1]; l.index[at] = l.index[at - 1]; --at;}
        l.khz[at] = khz; l.index[at] = (uint8_t)i; ++l.count;
    }
}

void setL3Level(unsigned idx) {
    if (!gL3.va || idx >= gL3Levels.count) return;
    const uint32_t row = gL3Levels.index[idx];
    wr32(gL3.va, kRegL3Vote, row);
    gL3.voted = (int)row;
    gL3.votedKHz = gL3Levels.khz[idx];
    native_cpufreq_l3_stat[4] = row;
    native_cpufreq_l3_stat[5] = gL3.votedKHz / 1000u;
    refreshRow();
}

void governorThread(void *, wait_result_t) {
    uint64_t lastIdle[kCpus] = {}, lastT = mach_absolute_time();
    for (unsigned c = 0; c < kCpus; ++c) lastIdle[c] = sheng_cpu_idle_mach((int)c);
    unsigned cur[3] = {}, down[3] = {}, quiet[3] = {};
    bool ready[3] = {};
    bool l3Ready = false;
    PdxFreqRetryState l3Retry = {0u, kPdxL3MaxGovRetries, false};
    native_cpufreq_l3_stat[7] = PDX_L3_DYNAMIC ? 1u : 0u;
    uint64_t boostAbs = 0, boostEnd = 0;
    nanoseconds_to_absolutetime((uint64_t)gBoostMs * 1000000, &boostAbs);
    auto readTouches = []() -> uint32_t { return &native_touch_hid_reports ? native_touch_hid_reports : (&native_hid_input_events ? native_hid_input_events[6] : 0); };
    auto readSubmits = []() -> uint32_t { return (&native_adreno_submit_us ? (uint32_t)native_adreno_submit_us[0] : 0) + (&native_adreno_method_stats ? native_adreno_method_stats[5][0] : 0); };
    uint32_t touches = readTouches();
    // NM-R28 render burst: the first GPU submit after the frame window lapsed holds the P domains at the top for
    // kRenderBoostMs; while touches or submits were seen in the last 5 s the loop polls those counters every 4 ms
    // so a touch or a first frame raises the vote within 4 ms instead of up to 16 ms.
    uint64_t rboostAbs = 0, rboostEnd = 0, activeAbs = 0, lastActive = 0;
    nanoseconds_to_absolutetime((uint64_t)kRenderBoostMs * 1000000, &rboostAbs);
    nanoseconds_to_absolutetime(5000000000ull, &activeAbs);
    uint64_t frameAbs = 0, frameEnd = 0;
    nanoseconds_to_absolutetime((uint64_t)gFrameMs * 1000000, &frameAbs);
    uint32_t submits = (&native_adreno_submit_us ? (uint32_t)native_adreno_submit_us[0] : 0) + (&native_adreno_method_stats ? native_adreno_method_stats[5][0] : 0), recent = 0;
    uint64_t winNs = 0, khzNs[3] = {}, busyNs[3] = {};
    uint32_t changes[3] = {};
    uint32_t full[3] = {}, late[3] = {};
    uint64_t fullVote[3] = {}, fullState[3] = {};   // sums of MHz over the windows counted in full
    uint64_t busiest = 0;
    for (;;) {
        pdxIdleNote(PdxIdleGov);
        if (pdxIdleDark()) {
            pdxIdleDarkWait(PdxIdleGov, pdx_gov_pace_ms(busiest));
        } else if (lastT - lastActive >= activeAbs) {
            IOSleep(16);
        } else {
            for (unsigned s = 0; s < 4; ++s) {
                IOSleep(4);
                if (s == 3) break;
                if (boostAbs && readTouches() != touches) break;
                if (frameAbs && mach_absolute_time() >= frameEnd && readSubmits() != submits) break;
            }
        }
        const uint64_t t = mach_absolute_time(), dt = t - lastT;
        lastT = t;
        if (!dt) continue;
        const uint32_t curTouches = readTouches();
        if (boostAbs && curTouches != touches) {
            touches = curTouches;
            if (t >= boostEnd) native_cpufreq_boosts = native_cpufreq_boosts + 1;
            boostEnd = t + boostAbs;
            lastActive = t;
        }
        if (frameAbs && (&native_adreno_submit_us || &native_adreno_method_stats)) {
            const uint32_t now = (&native_adreno_submit_us ? (uint32_t)native_adreno_submit_us[0] : 0) + (&native_adreno_method_stats ? native_adreno_method_stats[5][0] : 0);
            const bool fresh = now != submits;
            recent = ((recent << 1) | fresh) & 15;
            submits = now;
            if (fresh) lastActive = t;
            if (fresh && t >= frameEnd) {
                native_cpufreq_frame[0] = native_cpufreq_frame[0] + 1;
                frameEnd = t + frameAbs;
                rboostEnd = t + rboostAbs;
            } else if (__builtin_popcount(recent) >= 2) {
                if (t >= frameEnd) native_cpufreq_frame[0] = native_cpufreq_frame[0] + 1;
                frameEnd = t + frameAbs;
            }
        }
        const bool framing = t < frameEnd;
        if (framing) native_cpufreq_frame[1] = native_cpufreq_frame[1] + 1;
        const bool boost = t < boostEnd;
        const bool rboost = t < rboostEnd;
        uint64_t busy[3] = {};   // per mille of the busiest CPU
        for (unsigned c = 0; c < kCpus; ++c) {
            const uint64_t idle = sheng_cpu_idle_mach((int)c), di = idle - lastIdle[c];
            lastIdle[c] = idle;
            const uint64_t b = di >= dt ? 0 : (dt - di) * 1000 / dt;
            const int d = kCpuDomain[c];
            if (b > busy[d]) busy[d] = b;
        }
        busiest = busy[0] > busy[1] ? busy[0] : busy[1];
        if (busy[2] > busiest) busiest = busy[2];
        uint64_t ns = 0;
        absolutetime_to_nanoseconds(dt, &ns);
        winNs += ns;
        native_cpufreq_rec rec = {};
        rec.abs = t;
        rec.flags = (boost ? 1 : 0) | (framing ? 2 : 0) | (rboost ? 4 : 0);
        IOLockLock(gLock);
        for (unsigned d = 0; d < 3; ++d) {
            Window &w = gDomain[d];
            if (!w.va || !(rd32(w.va, kRegEnable) & 1)) continue;
            Levels &l = gLevels[d];
            if (!ready[d]) {
                buildLevels(d);
                if (!l.count) continue;
                w.preKHz = (rd32(w.va, kRegDomainState) & 0xff) * kXoKHz;
                cur[d] = l.count - 1;
                setLevel(d, cur[d]);
                ready[d] = true;
            }
            unsigned want = l.count - 1;
            const uint64_t fastUpThresh = (d > 0) ? 650u : 900u;
            if (busy[d] < fastUpThresh) {
                const uint64_t need = l.khz[cur[d]] * busy[d] * 125 / 100000;
                want = 0;
                while (want + 1 < l.count && l.khz[want] < need) ++want;
            }
            if (busy[d] >= 500 && cur[d] < l.count) {
                const uint32_t stateKHz = (rd32(w.va, kRegDomainState) & 0xff) * kXoKHz;
                volatile uint32_t *th = &native_cpufreq_throttle[d * 3];
                th[0] = th[0] + 1;
                if (stateKHz && stateKHz * 5 < l.khz[cur[d]] * 4) {
                    th[1] = th[1] + 1;
                    if (!th[2] || stateKHz / 1000 < th[2]) th[2] = stateKHz / 1000;
                }
                if (busy[d] >= 900 && stateKHz) {
                    ++full[d];
                    if (cur[d] + 1 < l.count) ++late[d];
                    fullVote[d] += l.khz[cur[d]] / 1000;
                    fullState[d] += stateKHz / 1000;
                }
            }
            if (framing) {
                const uint32_t effPct = (d > 0 && gFramePct < 75u) ? 75u : gFramePct;
                while (want + 1 < l.count && (uint64_t)l.khz[want] * 100 < (uint64_t)l.khz[l.count - 1] * effPct) ++want;
            }
            if (d > 0) quiet[d] = busy[d] < 100 ? quiet[d] + 1 : 0;
            if (boost || (d > 0 && rboost)) want = l.count - 1;
            else if (d > 0 && quiet[d] < 12)
                while (want + 1 < l.count && l.khz[want] * 2 < l.khz[l.count - 1]) ++want;
            if (want > cur[d]) {
                cur[d] = want; down[d] = 0; setLevel(d, want); ++changes[d];
            } else if (want < cur[d]) {
                const unsigned holdTicks = (d > 0) ? 6u : 4u;
                if (++down[d] >= holdTicks) {
                    const unsigned next = (d > 0 && cur[d] > want + 1u) ? (cur[d] - 1u) : want;
                    cur[d] = next; down[d] = 0; setLevel(d, next); ++changes[d];
                }
            } else {
                down[d] = 0;
            }
            khzNs[d] += (uint64_t)l.khz[cur[d]] / 1000 * ns;
            busyNs[d] += busy[d] * ns / 10;
            rec.vote_mhz[d] = (uint16_t)(l.khz[cur[d]] / 1000);
            rec.state_mhz[d] = (uint16_t)((rd32(w.va, kRegDomainState) & 0xff) * kXoKHz / 1000);
            rec.busy_pm[d] = (uint16_t)busy[d];
        }
        // Q2 + Q1: retry EPSS L3 initialization until enabled, then dynamically track CPU load & display sleep.
        if (gL3.va) {
            const bool darkNow = (native_legacy_display_sleeping != 0u) || pdxIdleDark();
            if (!l3Ready) {
                const bool en = (rd32(gL3.va, kRegEnable) & 1u) != 0u;
                if (en) {
                    buildL3Levels();
                    if (gL3Levels.count > 0u) {
                        gL3State = {};
                        gL3State.wasDark = darkNow;
                        gL3State.cur = (PDX_L3_DYNAMIC && darkNow) ? 0u : (gL3Levels.count - 1u);
                        setL3Level(gL3State.cur);
                        l3Ready = true;
                        (void)pdx_freq_retry_step(&l3Retry, true);
                    }
                } else if (l3Retry.attempts < l3Retry.maxAttempts) {
                    (void)pdx_freq_retry_step(&l3Retry, false);
                    native_cpufreq_l3_stat[6] = l3Retry.attempts;
                }
            } else if (gL3Levels.count > 0u) {
                PdxL3Input in = {};
                in.dynamicEnabled = (PDX_L3_DYNAMIC != 0);
                in.dark = darkNow;
                in.boost = boost;
                in.rboost = rboost;
                in.framing = framing;
                in.framePct = gFramePct < 75u ? 75u : gFramePct;
                for (unsigned d = 0; d < 3u; ++d) {
                    in.busy[d] = (uint32_t)busy[d];
                    if (ready[d] && gLevels[d].count > 0u && gLevels[d].khz[gLevels[d].count - 1u] > 0u) {
                        in.domRatioPm[d] = (uint32_t)((uint64_t)gLevels[d].khz[cur[d]] * 1000ull / gLevels[d].khz[gLevels[d].count - 1u]);
                    }
                }
                if (pdx_l3_step(&gL3State, gL3Levels.khz, gL3Levels.count, &in)) {
                    setL3Level(gL3State.cur);
                }
                native_cpufreq_l3_stat[0] = gL3State.upCount;
                native_cpufreq_l3_stat[1] = gL3State.downCount;
                native_cpufreq_l3_stat[2] = gL3State.sleepDrops;
                native_cpufreq_l3_stat[3] = gL3State.wakeBoosts;
            }
        }
        IOLockUnlock(gLock);
        if (native_cpufreq_rec *ring = native_cpufreq_ring) {
            const uint32_t n = __atomic_fetch_add(&native_cpufreq_count, 1u, __ATOMIC_RELAXED);
            ring[n & (kCpuFreqRing - 1)] = rec;
        }
        if (winNs >= 10000000000ull) {
            for (unsigned d = 0; d < 3; ++d) {
                native_cpufreq_gov[d * 3] = changes[d];
                native_cpufreq_gov[d * 3 + 1] = (uint32_t)(khzNs[d] / winNs);
                native_cpufreq_gov[d * 3 + 2] = (uint32_t)(busyNs[d] / winNs);
                changes[d] = 0; khzNs[d] = busyNs[d] = 0;
                native_cpufreq_ramp[d * 3] = full[d];
                native_cpufreq_ramp[d * 3 + 1] = late[d];
                native_cpufreq_ramp[d * 3 + 2] = fullVote[d] ? (uint32_t)(fullState[d] * 100 / fullVote[d]) : 0;
                full[d] = late[d] = 0; fullVote[d] = fullState[d] = 0;
            }
            winNs = 0;
        }
    }
}
}

extern "C" void sheng_cpufreq_poll(void) {
    if (!gMode || !gLock) return;
    IOLockLock(gLock);
    for (unsigned d = 0; d < 3; ++d) {
        Window &w = gDomain[d];
        bool wanted = gMode == 3 || (gMode == 2 && d == 0);
        if (w.va && wanted && w.voted < 0 && (rd32(w.va, kRegEnable) & 1)) voteDomain(d);
    }
    if (gL3.va && gMode >= 3 && gL3.voted < 0 && (rd32(gL3.va, kRegEnable) & 1)) voteL3();
    refreshRow();
    native_cpufreq_stage = 2;
    IOLockUnlock(gLock);
}

extern "C" void sheng_cpufreq_probe(void) {
    unsigned mode = 0, capMHz = 0, minMHz = 0, boostMs = 1000, frameMs = 300, framePct = 60;
    if (gPhysBase < 0x80000000UL) return;   // Guard QEMU virt where QCOM EPSS MMIO does not exist
    PE_parse_boot_argn("cpufreq", &mode, sizeof(mode));
    PE_parse_boot_argn("cpufreq-cap", &capMHz, sizeof(capMHz));
    PE_parse_boot_argn("cpufreq-min", &minMHz, sizeof(minMHz));
    PE_parse_boot_argn("cpufreq-boost-ms", &boostMs, sizeof(boostMs));
    PE_parse_boot_argn("cpufreq-frame-ms", &frameMs, sizeof(frameMs));
    gBoostMs = boostMs;
    PE_parse_boot_argn("cpufreq-frame-pct", &framePct, sizeof(framePct));
    gFrameMs = frameMs;
    gFramePct = framePct > 100 ? 100 : framePct;
    gFloorKHz = minMHz * 1000;
    if (!mode || gLock) return;
    gLock = IOLockAlloc();
    if (!gLock) return;
    native_cpufreq_stage = 1;
    gCapKHz = capMHz * 1000;
    for (unsigned d = 0; d < 3; ++d) mapWindow(gDomain[d], kDomainBase[d]);
    if (mode >= 3) mapWindow(gL3, kL3Base);
    gMode = mode;
    sheng_cpufreq_poll();
    if (mode >= 4) {
        thread_t thread = nullptr;
        if (kernel_thread_start(governorThread, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
    } else if (mode == 2 || mode == 3) {
        // Q2: retry unready domains/L3 on a bounded schedule instead of staying unvoted until a manual command.
        thread_t thread = nullptr;
        auto retryFn = [](void *, wait_result_t) {
            PdxFreqRetryState rs = {0u, kPdxL3MaxPollRetries, false};
            for (;;) {
                sheng_cpufreq_poll();
                bool allDone = true;
                IOLockLock(gLock);
                for (unsigned d = 0; d < 3u; ++d) {
                    const bool wanted = (gMode == 3u) || (gMode == 2u && d == 0u);
                    if (wanted && gDomain[d].va && gDomain[d].voted < 0) allDone = false;
                }
                if (gMode >= 3u && gL3.va && gL3.voted < 0) allDone = false;
                IOLockUnlock(gLock);
                if (!pdx_freq_retry_step(&rs, allDone)) {
                    native_cpufreq_l3_stat[6] = rs.attempts;
                    return;
                }
                native_cpufreq_l3_stat[6] = rs.attempts;
                IOSleep(500);
            }
        };
        if (kernel_thread_start(retryFn, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
    }
}
