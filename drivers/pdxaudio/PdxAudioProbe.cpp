// SPDX-License-Identifier: BSD-2-Clause-Patent
// Speaker playback on PDX234 (NM-R50), ported from sheng's AudioProbe.cpp (same SoC, same DSP firmware interface). One kernel thread,
// started over USB ("AUDIO start"), brings the path up in order; [audio] st= in the log and the AUDIO reply name the step reached:
//   10/11  the DSP period buffer (64 KiB of low DRAM, conventional in the UEFI map) and its pass-through SMMU streams
//   20     pins: primary MI2S to its LPASS function, QUP2 SE3 I2C, the amplifiers' shared reset (low 2 ms, then high)
//   30/31  QUP2 clocks and the GENI I2C engine at 400 kHz from the 19.2 MHz DFS level
//   40     the two CS35L45 amplifiers: identity and configuration (PdxCs35l45.c)
//   50-56  the audio DSP: "adsp_apps" packet router channel (registered at DSP start by pdx_audio_attach), framework readiness,
//          speaker device and playback stream graphs (ShengAudioReach.c), buffer mapping
//   57     a test tone ("AUDIO tone [ms]") played: amplifiers up, graphs prepared and started, periods queued, then all down again
// The microphones and the audio server plug-in's service are not part of this round; their code was left out.
#include "PdxAudioIdle.h"
#include <IOKit/IOLib.h>
#include <kern/sched_prim.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <libkern/c++/OSSharedPtr.h>
#include <kern/thread.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include "AppsSmmuLock.h"
#include <string.h>
extern "C" {
#include "../pdxpower/ShengAdsp.h"
#include "ShengGpr.h"
#include "ShengAudioReach.h"
#include "PdxCs35l45.h"
#include "GeniI2c.h"
#include "TouchBoard.h"
#include "SmmuBypass.h"
#include "ShengAudioAbi.h"
#include "../pdxpower/QcomRpmh.h"
}
#include <IOKit/IOService.h>
#include <libkern/OSKextLib.h>
#include <mach/kmod.h>

// NM-R50 c14: the IOKit service the audio server plug-in opens (ShengAudioService.cpp, built as a "late" unit: its static initializer
// is taken out of __mod_init_func and run here between preModLoad and postModLoad, as PdxBattery does).
extern kmod_info_t g_kernel_kmod_info;
extern "C" void sheng_audio_service_start(void);
extern "C" {extern volatile uint64_t native_audio_clock[4];}
extern "C" {extern volatile int native_gpu_addon4_stage __attribute__((weak_import)), native_gpu_addon4_status __attribute__((weak_import));}   // kern_exec.c: the plug-in directory's overlay mount   // defined in ShengAudioService.cpp
extern "C" {extern volatile uint32_t native_audio_trace[24] __attribute__((weak_import));}   // NM-R50 c22: iokit_rpc.c / IOUserClient.cpp kobject + open trace of audiomxd
extern "C" void native_audio_service_static_init(void) __asm__("__GLOBAL__sub_I_ShengAudioService.cpp");

extern "C" bool sm8550_gcc_update32(volatile uint32_t *,uint32_t,uint32_t) __attribute__((weak_import));

extern "C" ShengAdspChannel *sheng_adsp_channel(const char *, uint32_t, uint32_t, int, const ShengAdspClient *, void *) __attribute__((weak_import));
extern "C" int sheng_adsp_send(ShengAdspChannel *, const void *, uint32_t) __attribute__((weak_import));
// [0] stage (see the list above, x10 for sub-steps, 60 serving; negative: the step that failed), [1] last DSP status, [2] DSP
// answers, [3] buffer map handle, [4] periods sent, [5] periods returned, [6] amplifiers identified (bit per amplifier),
// [7] amplifiers with the PLL locked, [8] amplifiers reporting errors, [9] SMMU result (bit per stream, or an error code << 8),
// [10] bus 0 engine (proto << 24 | clock config), [11] bus 1 engine, [12] last opcode received, [13] I2C failures,
// [14] output starts | stops << 16, [15] ms from start to serving
extern "C" {volatile int32_t native_audio_stats[16];}
extern "C" {volatile int32_t native_audio_passed;}   // buffer answers command() passed on to handle()
// Per amplifier: device id, revision, EINT1, EINT2 while playing.
extern "C" {volatile uint32_t native_audio_amps[6][4];}   // six rows as the log prints them; PDX234 fills two
// The microphone path (audio bit 2, after the speaker graphs): [0] stage (positive progress, negative the step that failed), [1] last PRM
// status, [2] codec rail (bit 0 found, bit 1 voted), [3] TX SoundWire master version, [4] its link status, [5] device status register
// (2 bits per device number), [6] device 1 id bytes 5..4 | 3..0 low word, [7] high word, [8] the codec's efuse register, [9] its chip
// id registers, [10] TX macro MCLK control, [11] VA macro MCLK control, [12] master interrupt status, [13] component parameters,
// [14] reads that timed out, [15] ms the stage took
extern "C" {volatile int32_t native_mic_stats[16];}
// After the TX master start: TX macro 0x0/0x4/0x8/0x90, VA macro 0x0/0x4/0x80, master 0x4/0x18/0x1044/0x104c/0x5060/0x5064/0x5000, the TX
// SoundWire clock pin configuration, the slew register
extern "C" {volatile uint32_t native_mic_regs[16];}
extern "C" {volatile uint64_t native_audio_pa;}   // the DSP period buffer

namespace {
constexpr uint32_t kIntentSize = 512, kIntentCount = 20, kRing = 16, kMessage = 128;
constexpr uint32_t kPort = 0x2001;                   // our GPR port; every answer comes back to it
constexpr uint32_t kRate = SHENG_AUDIO_RATE, kChannels = SHENG_AUDIO_OUT_CHANNELS, kPeriodFrames = SHENG_AUDIO_PERIOD_FRAMES;
constexpr uint32_t kPeriodBytes = kPeriodFrames * kChannels * 2, kSlots = 8, kBufferBytes = 64 * 1024, kRingFrames = SHENG_AUDIO_RING_FRAMES;
// kLeadFrames: the least lead the plug-in is given (300 ms), so the audio server writes that far ahead. Its IO cycles come up to 157 ms
// late (i539: write-ahead -734..6738 frames with a 120 ms safety offset), and each late cycle was a gap; a run raises it when the DSP's
// queue needs more (syncPlayback).
constexpr uint32_t kInFlight = 4, kVoiceInFlight = 2, kLeadFrames = SHENG_AUDIO_OUT_LEAD_NORMAL, kKeepMs = 5000;
constexpr uint32_t kVoiceLeadMin = SHENG_AUDIO_VOICE_LEAD_MIN_FRAMES, kVoiceLeadMax = SHENG_AUDIO_VOICE_LEAD_MAX_FRAMES;
static_assert(sizeof(ShengAudioControl) <= SHENG_AUDIO_DIAG_OFFSET, "ShengAudioControl overlaps Diag");
static_assert(sizeof(ShengAudioDiag) <= SHENG_AUDIO_TRACE_OFFSET - SHENG_AUDIO_DIAG_OFFSET, "ShengAudioDiag overlaps Trace");
static inline uint32_t activeInFlight(bool voice) { return voice ? kVoiceInFlight : kInFlight; }
static inline uint32_t computeLeadFrames(int64_t baseLead, bool voice) {
    if (voice) {
        const int64_t want = baseLead + 360; /* +7.5 ms cushion over measured DSP queue lead */
        if (want < (int64_t)kVoiceLeadMin) return kVoiceLeadMin;
        if (want > (int64_t)kVoiceLeadMax) return kVoiceLeadMax;
        return (uint32_t)want;
    }
    const int64_t want = baseLead + 2 * (int64_t)kPeriodFrames;
    if (want < (int64_t)kLeadFrames) return kLeadFrames;
    if (want > 24000) return 24000;
    return (uint32_t)want;
}
static inline uint32_t computeVoiceRttFrames(uint32_t voiceLeadFrames) {
    /* Output (voiceLead + 5 ms hw) + Input (20 ms capture safety + 5 ms hw) -> 50..55 ms <= 60 ms */
    return voiceLeadFrames + SHENG_AUDIO_VOICE_DEV_LATENCY + SHENG_AUDIO_IN_SAFETY_VOICE + SHENG_AUDIO_VOICE_DEV_LATENCY;
}
// Capture periods (mono) live in the second half of the DSP buffer; the microphone graphs start in this order and stop in reverse.
constexpr uint32_t kCapBytes = kPeriodFrames * 2, kCapOffset = 32 * 1024, kCapSlots = 8;
const uint32_t kMicUp[2] = {AR_SG_MIC, AR_SG_CAPTURE}, kMicDown[2] = {AR_SG_CAPTURE, AR_SG_MIC};
constexpr uint64_t kGcc = 0x00100000ULL, kTlmm = 0x0f100000ULL, kSmmu = 0x15000000ULL;
constexpr uint64_t kSe[1] = {0x0088c000ULL};   // PDX234: QUP2 SE3 (qupv3_se11_i2c)
// GCC (gcc-sm8550.c): vote registers and bits, branch halt registers, the engines' DFS clock sources.
constexpr uint32_t kVote1 = 0x52008, kVote1Bits = 0;   // PDX234: nothing on QUP1
constexpr uint32_t kVote2 = 0x52010, kVote2Bits = (1u << 0) | (1u << 1) | (1u << 2) | (1u << 3) | (1u << 7);   // wrap2 core, s/m AHB, core 2x, S3
constexpr uint32_t kHalts[] = {0x233cc, 0x233d0, 0x233d4, 0x23004, 0x1e3ac};
constexpr uint32_t kRcg[1] = {0x1e3b8};   // gcc_qupv3_wrap2_s3_clk_src
// TLMM pins (PDX234 stock dtbo): primary MI2S 126 sck / 127 data0 / 128 data1 / 129 ws (function 1, 2 mA as Sony sets them), QUP2 SE3
// I2C 68/69 (function 1, pull-up), the amplifiers' shared reset 183. Their shared interrupt (182) stays an input: status is polled.
constexpr unsigned kI2sPins[] = {126, 127, 128, 129}, kI2cPins[] = {68, 69}, kResetPin = 183;
constexpr uint16_t kStreams[] = {0x1001, 0x1081, 0x1061};
// GENI I2C at 400 kHz from 19.2 MHz (i2c-qcom-geni.c): divider 2, high 5, low 11, cycle 22.
constexpr uint32_t kSclCounters = 5u << 20 | 11u << 10 | 22u, kClkCfg = 2u << 4 | 1u;
const int16_t kSine[64] = {0, 3212, 6393, 9512, 12539, 15446, 18204, 20787, 23170, 25329, 27245, 28898, 30273, 31356, 32137, 32609,
    32767, 32609, 32137, 31356, 30273, 28898, 27245, 25329, 23170, 20787, 18204, 15446, 12539, 9512, 6393, 3212, 0, -3212, -6393, -9512,
    -12539, -15446, -18204, -20787, -23170, -25329, -27245, -28898, -30273, -31356, -32137, -32609, -32767, -32609, -32137, -31356, -30273,
    -28898, -27245, -25329, -23170, -20787, -18204, -15446, -12539, -9512, -6393, -3212};

struct Region {OSSharedPtr<IOMemoryMap> keep; uintptr_t va = 0;};
bool mapRegion(uint64_t phys, uint64_t length, Region &region, IOOptionBits cache = kIOMapInhibitCache) {
    IODeviceMemory *memory = IODeviceMemory::withRange(phys, length);
    if (!memory) return false;
    region.keep = OSSharedPtr<IOMemoryMap>(memory->map(kIOMapAnywhere | cache), OSNoRetain);
    memory->release();
    region.va = region.keep ? static_cast<uintptr_t>(region.keep->getVirtualAddress()) : 0;
    return region.va != 0;
}
uint32_t rd32(uintptr_t base, uint32_t reg) {return *reinterpret_cast<volatile uint32_t *>(base + reg);}
void wr32(uintptr_t base, uint32_t reg, uint32_t value) {
    *reinterpret_cast<volatile uint32_t *>(base + reg) = value;
    __asm__ volatile("dsb sy" ::: "memory");
}
void cacheClean(const void *p, size_t len) {
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    const size_t line = 4u << ((ctr >> 16) & 15);
    for (uintptr_t a = reinterpret_cast<uintptr_t>(p) & ~(line - 1), end = reinterpret_cast<uintptr_t>(p) + len; a < end; a += line)
        __asm__ volatile("dc cvac, %0" :: "r"(a) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");
}
uint32_t ioRd(void *ctx, uint32_t reg) {return rd32(reinterpret_cast<uintptr_t>(ctx), reg);}
void ioWr(void *ctx, uint32_t reg, uint32_t value) {wr32(reinterpret_cast<uintptr_t>(ctx), reg, value);}
uint32_t smmuRd(void *ctx, unsigned o) {return rd32(reinterpret_cast<uintptr_t>(ctx), o);}
void smmuWr(void *ctx, unsigned o, uint32_t v) {wr32(reinterpret_cast<uintptr_t>(ctx), o, v);}
int32_t smmuErrorCode(const char *e) {
    static const char *const names[] = {"SMMU AArch64 stage 1 unsupported", "DMA exceeds SMMU address width", "unsupported SMMU geometry",
        "conflicting stream mapping", "reserved context bank is not a bypass bank", "no free stream-match group",
        "SMMU bypass bank readback", "SMMU stream context readback", "SMMU stream mapping readback", "no free context bank", "bad window",
        "SMMU window bank readback", "SMMU window stream readback"};
    for (unsigned i = 0; i < sizeof names / sizeof *names; ++i) if (strcmp(e, names[i]) == 0) return static_cast<int32_t>(i) + 1;
    return 99;
}
uint64_t nowMs() {uint64_t ns; absolutetime_to_nanoseconds(mach_absolute_time(), &ns); return ns / 1000000;}
void fail(int step) {native_audio_stats[0] = -step;}
void stage(int step) {native_audio_stats[0] = step;}

struct Audio {
    Region gccLow, gcc18, gcc1e, gcc23, gccVote, smmu, se[1];
    Region pins[16];
    unsigned pinCount;
    GeniI2c bus[1];
    OSSharedPtr<IOBufferMemoryDescriptor> buffer;
    uint8_t *bufferVa;
    uint64_t bufferPa;
    Region low;
    uint64_t dspAddr;   // the buffer as the DSP takes it
    ShengAdspChannel *channel;
    PdxWake wake;
    PdxIdle idle;
    uint32_t parks, resumes, noPark;
    IOSimpleLock *ringLock;
    struct {uint32_t length; uint8_t data[kMessage];} ring[kRing];
    uint32_t ringHead, ringCount, token, handle;
    volatile uint32_t up;
    uint32_t toneMs, atten, mode;
    // The shared memory of the service (ShengAudioAbi.h).
    OSSharedPtr<IOBufferMemoryDescriptor> control, outRing, inRing;
    ShengAudioControl *ctl;
    int16_t *out;
    volatile uint32_t want;            // ShengAudioOutputRunning / ShengAudioInputRunning as the plug-in asks
    volatile uint32_t serving;         // the service accepts requests
    bool running, statusRead, tone;
    uint64_t next, done, first;        // playback periods: next to send, returned so far, the first of this run (all absolute)
    uint64_t stopAsked;                // ms when the plug-in stopped output; the path stays up kKeepMs longer
    uint32_t inFlight;
    // Capture for the plug-in's input stream, once the microphone test passed: periods read from the DSP land in the capture ring at
    // capPos, which advances by the frames each one carries (both directions share one clock); syncCapture moves it when the DSP's clock
    // drifts from the host's.
    int16_t *in;
    bool micReady, capturing;
    uint64_t capNext, capDone, capPos;   // capture periods asked and returned; the timeline frame the next captured sample goes to
    uint32_t capInFlight;
    // NM-R72 c131 (Pack C-3): hot-switch route & low-latency voice mode state.
    volatile uint32_t wantRoute;         // 0=Speaker, 1=Receiver
    volatile uint32_t wantVoiceMode;     // 0=normal media, 1=low-latency voice
    uint32_t appliedRoute, appliedVoiceMode;
    bool recalLead, voiceCallSeen;
    uint64_t recalAtDone;
};
Audio gAudio;

// Register the wait under the same interlock used by both producers.
void wakeRequests() {
    IOSimpleLockLock(gAudio.ringLock);
    gAudio.wake.signal();
    IOSimpleLockUnlock(gAudio.ringLock);
    thread_wakeup((event_t)&gAudio.ringCount);
}

// DSP thread: copy and wake, nothing else.
void dspState(void *, int up) {
    __atomic_store_n(&gAudio.up, up ? 1u : 0u, __ATOMIC_RELEASE);
    thread_wakeup((event_t)&gAudio.ringCount);
}
void dspReceive(void *, const uint8_t *data, uint32_t length) {
    IOSimpleLockLock(gAudio.ringLock);
    if (gAudio.ringCount < kRing) {
        auto &slot = gAudio.ring[(gAudio.ringHead + gAudio.ringCount) % kRing];
        slot.length = length < kMessage ? length : kMessage;
        memcpy(slot.data, data, slot.length);
        gAudio.ringCount++;
    }
    IOSimpleLockUnlock(gAudio.ringLock);
    thread_wakeup((event_t)&gAudio.ringCount);
}
// The next answer, waiting up to ms; false on timeout.
bool nextAnswer(ArAnswer &a, uint32_t ms, bool serve = false, unsigned seen = 0) {
    const uint64_t end = nowMs() + ms;
    for (;;) {
        uint8_t data[kMessage];
        uint32_t length = 0;
        IOSimpleLockLock(gAudio.ringLock);
        if (gAudio.ringCount) {
            auto &slot = gAudio.ring[gAudio.ringHead];
            length = slot.length <= sizeof(data) ? slot.length : 0;
            memcpy(data, slot.data, length);
            gAudio.ringHead = (gAudio.ringHead + 1) % kRing;
            gAudio.ringCount--;
        }
        IOSimpleLockUnlock(gAudio.ringLock);
        if (length) {
            if (ar_parse(data, length, &a) == ArBad) continue;
            native_audio_stats[2] = native_audio_stats[2] + 1;
            native_audio_stats[12] = (int32_t)a.opcode;
            return true;
        }
        const uint64_t now = nowMs();
        if (now >= end) return false;
        uint64_t deadline;
        clock_interval_to_deadline((uint32_t)(end - now), kMillisecondScale, &deadline);
        IOSimpleLockLock(gAudio.ringLock);
        const bool changed = gAudio.wake.interrupted(serve,seen);
        const bool sleep = !changed && !gAudio.ringCount &&
            assert_wait_deadline((event_t)&gAudio.ringCount,THREAD_UNINT,deadline) == THREAD_WAITING;
        IOSimpleLockUnlock(gAudio.ringLock);
        if (changed) return false;  // process control even without a DSP answer
        if (sleep) thread_block(THREAD_CONTINUE_NULL);
    }
}
bool send(const uint8_t *packet, uint32_t length) {return length && sheng_adsp_send(gAudio.channel, packet, length) == 0;}
// Sends an APM command and waits for its basic result (or, for the map, the handle).
// Buffer answers that arrive while a command waits for its result belong to the running streams: once the service runs they go to handle()
// ([audio-sync] passed=). Dropping them (until i537) left inFlight / capInFlight counting buffers the DSP had returned, so every graph
// command during playback or capture shrank the DSP's queue until the stream starved: the stutter of playback and recordings.
void handle(const ArAnswer &a);
bool command(uint32_t length, const uint8_t *packet, uint32_t opcode) {
    if (!send(packet, length)) return false;
    ArAnswer a;
    const uint64_t end = nowMs() + 2000;
    while (nowMs() < end) {
        if (!nextAnswer(a, 2000)) break;
        if (a.opcode == AR_OP_MEM_MAP_DONE && opcode == AR_OP_MEM_MAP) {gAudio.handle = a.handle; native_audio_stats[3] = (int32_t)a.handle; return true;}
        if (a.opcode == GPR_OP_BASIC_RESULT && a.result_opcode == opcode) {native_audio_stats[1] = (int32_t)a.status; return a.status == 0;}
        if ((a.opcode == AR_OP_PRM_REQUEST_DONE && opcode == AR_OP_PRM_REQUEST) || (a.opcode == AR_OP_PRM_RELEASE_DONE && opcode == AR_OP_PRM_RELEASE)) {
            native_mic_stats[1] = (int32_t)a.status;
            return a.status == 0;
        }
        if (gAudio.serving && (a.opcode == AR_OP_WRITE_DONE || a.opcode == AR_OP_READ_DONE)) {
            handle(a);
            native_audio_passed = native_audio_passed + 1;
        }
    }
    native_audio_stats[1] = -60;
    return false;
}

// NM-R50 c4: the last I2C failure: path << 28 (1 GENI error, 2 timeout ladder, 3 start refused) | error << 24 | M_IRQ status bits 23:0.
volatile uint32_t gI2cLast, gAmpErr[2];
volatile uint32_t gBusReady;
// One I2C transfer on bus b, waiting by polling (20 us steps, 20 ms per stage of the timeout ladder).
bool transfer(unsigned b, uint8_t address, const Cs35Action &act, uint32_t *value) {
    GeniI2c &g = gAudio.bus[b];
    g.address = address;
    const int started = act.read_length ? geni_i2c_start_read_bytes(&g, act.bytes, act.length, act.read_length)
                                        : geni_i2c_start_write_bytes(&g, act.bytes, act.length);
    if (started) {gI2cLast = 3u << 28 | (uint32_t)(started & 0xf) << 24; return false;}
    for (int stageLeft = 3; stageLeft > 0; ) {
        for (unsigned i = 0; i < 1000; ++i) {
            const int r = geni_i2c_poll(&g);
            if (r == GeniDone) {if (value) *value = cs35_wire_value(g.rx); return true;}
            if (r == GeniFailed) {
                native_audio_stats[13] = native_audio_stats[13] + 1;
                gI2cLast = 1u << 28 | (uint32_t)(g.error & 0xf) << 24 | (g.error_status & 0xffffffu);
                return false;
            }
            IODelay(20);
        }
        const int r = geni_i2c_timeout(&g);
        if (r != GeniPending) break;
        --stageLeft;
    }
    native_audio_stats[13] = native_audio_stats[13] + 1;
    gI2cLast = 2u << 28 | (uint32_t)(g.error & 0xf) << 24 | (g.error_status & 0xffffffu);
    return false;
}
// Runs a program on one amplifier; false on the first failed transfer.
bool runProgram(unsigned amp, const Cs35Step *steps, unsigned count, Cs35Run &run) {
    const unsigned b = 0;
    const uint8_t address = cs35_address(amp);
    cs35_run_start(&run, steps, count);
    for (;;) {
        Cs35Action act;
        const int k = cs35_run_next(&run, &act);
        if (k == Cs35Finished) return true;
        if (k == Cs35Wait) {IOSleep(act.delay_ms); continue;}
        uint32_t value = 0;
        if (!transfer(b, address, act, &value)) return false;
        cs35_run_result(&run, value);
    }
}

// The DSP's audio streams in pass-through (the bypass bank the storage and touch drivers share). Programming a translating context for
// them reset the board every time (i496 to i502, whatever bank or table): the hypervisor does not let the kernel translate them.
// NM-R50 c2: finer markers inside step 10, read over USB while the thread runs (AUDIO prints sub=).
volatile int32_t gSub;
inline void sub(int v) {__atomic_store_n(&gSub, v, __ATOMIC_RELEASE); __asm__ volatile("dsb sy" ::: "memory");}
// AUDIO start options: skip the SMMU writes / the buffer clear, and stop once a stage above maxStage is reached (0: no limit).
bool gNoSmmu, gNoClear;
int gMaxStage;

bool setupSmmu() {
    sub(1040);
    if (!gAudio.smmu.va && !mapRegion(kSmmu, TB_APPS_SMMU_SIZE, gAudio.smmu)) return false;
    struct smmu_io io = {reinterpret_cast<void *>(gAudio.smmu.va), smmuRd, smmuWr};
    sub(1041);
    AppsSmmuLock smmuGuard;
    if (!smmuGuard.ready()) return false;
    int32_t result = 0;
    for (unsigned i = 0; i < sizeof kStreams / sizeof *kStreams; ++i) {
        sub(1050 + (int)i);
        struct smmu_plan plan = smmu_plan_bypass(&io, kStreams[i], gAudio.bufferPa, kBufferBytes);
        sub(1060 + (int)i);
        const char *e = plan.error ? plan.error : smmu_configure_bypass(&io, &plan, kStreams[i]);
        if (!e) result |= 1 << i;
        else if (!(result >> 8)) result |= smmuErrorCode(e) << 8;
    }
    native_audio_stats[9] = result;
    sub(1070);
    return (result & 1) != 0;
}

// The DSP takes 32-bit buffer addresses (its client hands it 32-bit IOVAs; i491 to i495: a buffer above 4 GiB was refused with status 1),
// and every page the kernel owns lies above 4 GiB. The buffer is 64 KiB of low DRAM the UEFI memory map leaves conventional and nothing
// uses after boot (the gap 0xCCF80000 to 0xD8000000; audio-pa moves it), mapped write-combined (normal non-cacheable: memset and
// memcpy need normal memory). The DSP takes it as address | stream index << 32: index 1 of the audio streams (0x1001 & 0xf), as its
// client sends it; i491 to i495 sent a 36-bit address, whose upper word the DSP read as stream 8 and refused with status 1.
constexpr uint64_t kLowBuffer = 0xd0000000ULL;   // PDX234: inside the conventional 0xC7CC0000-0xD4D00000 (MemoryMapLib.c)
uint32_t gPreSum, gPreNonzero;
// NM-R50 c3: the DSP buffer is a write-combined mapping. Library memset/memcpy reset the board on it (c2: sub=1020 hung in memset;
// the same DC ZVA fault as R36-R40 on the ADSP carveout), so it is only written with plain aligned 32-bit stores.
void wcZero(void *dst, uint32_t bytes) {
    volatile uint32_t *d = static_cast<volatile uint32_t *>(dst);
    for (uint32_t i = 0; i < bytes / 4; ++i) d[i] = 0;
    __asm__ volatile("dsb sy" ::: "memory");
}
void wcCopy(void *dst, const void *src, uint32_t bytes) {   // dst and src 4-byte aligned, bytes a multiple of 4
    volatile uint32_t *d = static_cast<volatile uint32_t *>(dst);
    const uint32_t *q = static_cast<const uint32_t *>(src);
    for (uint32_t i = 0; i < bytes / 4; ++i) d[i] = q[i];
}
uint64_t gPaOverride;   // AUDIO pa <hex>, before start
uint64_t bufferPa() {
    uint64_t pa = kLowBuffer;
    PE_parse_boot_argn("audio-pa", &pa, sizeof pa);
    if (gPaOverride) pa = gPaOverride;
    return pa;
}
// Read-only: XOR and non-zero word count of 64 KiB at pa (AUDIO scan, and step 10 before the clear).
bool scanLow(uint64_t pa, Region &r, uint32_t &sum, uint32_t &nonzero) {
    if ((pa & 0xfff) || pa + kBufferBytes > 0x100000000ULL) return false;
    if (!r.va && !mapRegion(pa, kBufferBytes, r, kIOMapWriteCombineCache)) return false;
    sum = 0; nonzero = 0;
    for (uint32_t i = 0; i < kBufferBytes / 4; ++i) {const uint32_t v = reinterpret_cast<volatile uint32_t *>(r.va)[i]; sum ^= v; nonzero += v != 0;}
    return true;
}
bool setupBuffer() {
    const uint64_t pa = bufferPa();
    sub(1010);
    if (!scanLow(pa, gAudio.low, gPreSum, gPreNonzero)) return false;
    gAudio.bufferPa = pa;
    gAudio.dspAddr = pa | 1ull << 32;
    gAudio.bufferVa = reinterpret_cast<uint8_t *>(gAudio.low.va);
    native_audio_pa = gAudio.bufferPa;
    sub(1020);
    if (!gNoClear) wcZero(gAudio.bufferVa, kBufferBytes);
    __asm__ volatile("dsb sy" ::: "memory");
    sub(1021);
    return true;
}

bool setupPins() {
    auto pin = [](unsigned gpio) -> uintptr_t {
        if (gAudio.pinCount >= 16 || !mapRegion(kTlmm + tb_tlmm_ctl(gpio), 0x1000, gAudio.pins[gAudio.pinCount])) return 0;
        return gAudio.pins[gAudio.pinCount++].va;
    };
    for (unsigned g : kI2sPins) {uintptr_t p = pin(g); if (!p) return false; wr32(p, 0, 1u << 2 | 0u << 6);}
    for (unsigned g : kI2cPins) {uintptr_t p = pin(g); if (!p) return false; wr32(p, 0, 1u << 2 | 0u << 6 | 3u);}
    uintptr_t reset = pin(kResetPin);
    if (!reset) return false;
    wr32(reset, 4, 0);                       // output low
    wr32(reset, 0, 1u << 9 | 1u << 12);      // GPIO, output enabled, 2 mA, no pull; bit 12 egpio_enable: GPIO183 is an eGPIO
                                             // (bit 11 egpio_present) and without bit 12 the pad stays with the LPASS island (c4: amps NACK)
    IOSleep(2);
    wr32(reset, 4, 1u << 1);                 // release
    IOSleep(3);
    return true;
}

bool setupClocks() {
    if (!mapRegion(kGcc, 0x1000, gAudio.gccLow) || !mapRegion(kGcc + 0x18000, 0x1000, gAudio.gcc18) ||
        !mapRegion(kGcc + 0x1e000, 0x1000, gAudio.gcc1e) || !mapRegion(kGcc + 0x23000, 0x1000, gAudio.gcc23) ||
        !mapRegion(kGcc + 0x52000, 0x1000, gAudio.gccVote)) return false;
    wr32(gAudio.gccVote.va, TB_GCC_GPLL0_ENABLE & 0xfff, rd32(gAudio.gccVote.va, TB_GCC_GPLL0_ENABLE & 0xfff) | 1u);
    for (unsigned i = 0; i < 10000 && !(rd32(gAudio.gccLow.va, TB_GCC_GPLL0_MODE) & (1u << 31)); ++i) IODelay(10);
    if (kVote1Bits) wr32(gAudio.gccVote.va, kVote1 & 0xfff, rd32(gAudio.gccVote.va, kVote1 & 0xfff) | kVote1Bits);
    if (sm8550_gcc_update32) {
        if (!sm8550_gcc_update32(reinterpret_cast<volatile uint32_t *>(gAudio.gccVote.va + (kVote2 & 0xfff)),0,kVote2Bits)) return false;
    } else wr32(gAudio.gccVote.va, kVote2 & 0xfff, rd32(gAudio.gccVote.va, kVote2 & 0xfff) | kVote2Bits);
    auto halt = [](uint32_t reg) -> uint32_t {
        const uintptr_t page = (reg >> 12) == 0x18 ? gAudio.gcc18.va : (reg >> 12) == 0x1e ? gAudio.gcc1e.va : gAudio.gcc23.va;
        return rd32(page, reg & 0xfff);
    };
    bool ok = false;
    for (unsigned i = 0; i < 2000 && !ok; ++i) {
        ok = true;
        for (uint32_t reg : kHalts) {const uint32_t v = halt(reg); if ((v & TB_CBCR_CLK_OFF) && !(v & 2u)) ok = false;}
        if (!ok) IODelay(10);
    }
    return ok;   // never touch an engine without running clocks
}

// Brings one engine to I2C at 400 kHz if the boot loader left it unconfigured, then hands it to the transfer core.
bool setupBus(unsigned b) {
    if (!mapRegion(kSe[b], TB_SE_SIZE, gAudio.se[b])) return false;
    const uintptr_t se = gAudio.se[b].va;
    const uintptr_t rcg = gAudio.gcc1e.va + (kRcg[b] & 0xfff);
    unsigned level = 0xff;
    for (unsigned l = 0; l < TB_DFS_LEVELS && level == 0xff; ++l) {
        const uint64_t hz = tb_dfs_level_hz(rd32(rcg, TB_RCG_PERF_CFG(l)), rd32(rcg, TB_RCG_PERF_M(l)), rd32(rcg, TB_RCG_PERF_N(l)));
        if (hz == 19200000ULL) level = l;
    }
    const uint32_t proto = (rd32(se, GENI_FW_REVISION) >> 8) & 0xff;
    native_audio_stats[10 + b] = (int32_t)(proto << 24 | (rd32(se, GENI_CLK_CFG) & 0xffffff));
    if (proto != GENI_PROTO_I2C) return false;
    if (!(rd32(se, GENI_CLK_CFG) & 1u) || !rd32(se, GENI_SCL_COUNTERS)) {
        if (level == 0xff) return false;
        wr32(se, 0x28, rd32(se, 0x28) | 0x7fu);             // clock gating controls on
        wr32(se, 0xe30, rd32(se, 0xe30) | 0xfu);            // DMA clock gating controls on
        wr32(se, 0x24, 0x7fu);                              // default output control
        wr32(se, 0x20, 1u);                                 // force default
        wr32(se, 0xe18, 0);                                 // no GSI events
        wr32(se, 0x7c, level);
        wr32(se, GENI_CLK_CFG, kClkCfg);
        wr32(se, GENI_SCL_COUNTERS, kSclCounters);
    }
    const GeniIo io = {ioRd, ioWr, reinterpret_cast<void *>(se)};
    uint32_t config = 0;
    if (geni_i2c_prepare(&gAudio.bus[b], &io, 0x40, &config)) return false;
    native_audio_stats[10 + b] = (int32_t)config;
    gBusReady = 1;
    return true;
}

bool setupAmps() {
    Cs35Step steps[CS35_MAX_STEPS];
    Cs35Run run;
    int32_t found = 0;
    for (unsigned amp = 0; amp < CS35_AMPS; ++amp) {
        const unsigned n = cs35_init_program(steps, cs35_slot(amp));
        gI2cLast = 0;
        if (!runProgram(amp, steps, n, run)) {if (amp < 2) gAmpErr[amp] = gI2cLast; continue;}
        native_audio_amps[amp][0] = run.reads[0];
        native_audio_amps[amp][1] = run.reads[1];
        native_audio_amps[amp][3] = run.reads[2];   // EINT_4 at init (bit 1: OTP boot done)
        found |= 1 << amp;
    }
    native_audio_stats[6] = found;
    if (gAudio.ctl) {
        for (unsigned amp = 0; amp < CS35_AMPS; ++amp) {
            if (!(found & (1 << amp))) continue;
            const unsigned rn = cs35_pcm_ctrl_read_program(steps);
            if (runProgram(amp, steps, rn, run)) gAudio.ctl->amp_reg7000[amp] = run.reads[0];
            gAudio.ctl->amp_vol_qdb[amp] = CS35_SPK_VOL_QDB;
            gAudio.ctl->amp_gain_code[amp] = CS35_PCM_GAIN;
        }
    }
    return found != 0;
}

void applyRouteToAmps(uint32_t route, bool countSwitch) {
    const int rcv = route == ShengAudioRouteReceiver ? 1 : 0;
    Cs35Step steps[CS35_MAX_STEPS];
    Cs35Run run;
    for (unsigned amp = 0; amp < CS35_AMPS; ++amp) {
        if (!(native_audio_stats[6] & (1 << amp))) continue;
        const unsigned n = cs35_route_program(steps, amp, rcv);
        if (runProgram(amp, steps, n, run) && gAudio.ctl) {
            gAudio.ctl->amp_reg7000[amp] = run.reads[0];
        }
        if (gAudio.ctl) {
            gAudio.ctl->amp_vol_qdb[amp] = cs35_route_amp_vol_qdb(amp, rcv);
            gAudio.ctl->amp_gain_code[amp] = CS35_PCM_GAIN;
        }
    }
    gAudio.appliedRoute = route;
    if (gAudio.ctl) {
        gAudio.ctl->route = route;
        if (countSwitch) gAudio.ctl->route_switches = gAudio.ctl->route_switches + 1;
    }
}

void readAmpStatus() {
    Cs35Step steps[CS35_MAX_STEPS];
    Cs35Run run;
    int32_t locked = 0, errors = 0;
    for (unsigned amp = 0; amp < CS35_AMPS; ++amp) {
        if (!(native_audio_stats[6] & (1 << amp))) continue;
        const unsigned n = cs35_status_program(steps);
        if (!runProgram(amp, steps, n, run)) continue;
        native_audio_amps[amp][2] = run.reads[0];
        native_audio_amps[amp][3] = run.reads[1];
        if (run.reads[1] & CS35_EINT2_PLL_LOCK) locked |= 1 << amp;
        if (run.reads[0] & CS35_EINT1_ERRORS) errors |= 1 << amp;
    }
    native_audio_stats[7] = locked;
    native_audio_stats[8] = errors;
}

void powerDownAmps() {
    Cs35Step steps[CS35_MAX_STEPS];
    Cs35Run run;
    for (unsigned amp = 0; amp < CS35_AMPS; ++amp) {
        if (!(native_audio_stats[6] & (1 << amp))) continue;
        runProgram(amp, steps, cs35_power_down_program(steps), run);
    }
}

bool waitUp(uint32_t ms) {
    const uint64_t end = nowMs() + ms;
    while (!__atomic_load_n(&gAudio.up, __ATOMIC_ACQUIRE)) {
        if (nowMs() >= end) return false;
        IOSleep(10);
    }
    return true;
}

// Asks until the framework manager says ready (status 1), 100 ms apart, at most 100 times.
bool dspReady() {
    uint8_t b[GPR_MAX_PACKET];
    for (unsigned query = 0; query < 100; ++query) {
        const GprPacket q = {.dst_domain = GPR_DOMAIN_ADSP, .src_domain = GPR_DOMAIN_APPS, .src_port = kPort, .dst_port = GPR_PORT_APM,
                             .token = ++gAudio.token, .opcode = GPR_OP_APM_GET_SPF_STATE};
        if (send(b, gpr_encode(b, sizeof b, &q, nullptr, 0))) {
            const uint64_t end = nowMs() + 1000;
            ArAnswer a;
            while (nowMs() < end && nextAnswer(a, 1000)) {
                if (a.opcode == GPR_OP_APM_SPF_STATE) {native_audio_stats[1] = (int32_t)a.status; if (a.status == 1) return true; break;}
                if (a.opcode == GPR_OP_BASIC_RESULT && a.result_opcode == GPR_OP_APM_GET_SPF_STATE) {native_audio_stats[1] = (int32_t)a.status; break;}
            }
        }
        IOSleep(100);
    }
    fail(51);
    return false;
}

bool setupShared() {
    const IOOptionBits shared = static_cast<IOOptionBits>(kIODirectionInOut) | static_cast<IOOptionBits>(kIOMemoryKernelUserShared);
    gAudio.control = OSSharedPtr<IOBufferMemoryDescriptor>(IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, shared, PAGE_SIZE, PAGE_SIZE), OSNoRetain);
    gAudio.outRing = OSSharedPtr<IOBufferMemoryDescriptor>(IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, shared,
        kRingFrames * SHENG_AUDIO_OUT_CHANNELS * 2, PAGE_SIZE), OSNoRetain);
    gAudio.inRing = OSSharedPtr<IOBufferMemoryDescriptor>(IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, shared,
        kRingFrames * SHENG_AUDIO_IN_CHANNELS * 2, PAGE_SIZE), OSNoRetain);
    if (!gAudio.control || !gAudio.outRing || !gAudio.inRing) return false;
    gAudio.ctl = static_cast<ShengAudioControl *>(gAudio.control->getBytesNoCopy());
    gAudio.out = static_cast<int16_t *>(gAudio.outRing->getBytesNoCopy());
    gAudio.in = static_cast<int16_t *>(gAudio.inRing->getBytesNoCopy());
    memset(gAudio.ctl, 0, PAGE_SIZE);
    memset(gAudio.out, 0, kRingFrames * SHENG_AUDIO_OUT_CHANNELS * 2);
    memset(gAudio.inRing->getBytesNoCopy(), 0, kRingFrames * SHENG_AUDIO_IN_CHANNELS * 2);
    mach_timebase_info_data_t tb;
    clock_timebase_info(&tb);
    ShengAudioControl *c = gAudio.ctl;
    c->rate = kRate; c->out_channels = SHENG_AUDIO_OUT_CHANNELS; c->in_channels = SHENG_AUDIO_IN_CHANNELS;
    c->period_frames = kPeriodFrames; c->ring_frames = kRingFrames; c->lead_frames = kLeadFrames;
    // 128-bit: with the 19.2 MHz timer (timebase 625/12) 1e9 * 12 << 32 overflows 64 bits, which made the shared timeline run 3.5 times
    // too fast for the plug-in and the audio server (113.7 ticks per frame instead of 400): choppy playback and capture until i535.
    {   // PDX234: no 128-bit division in this kernel (___udivti3); the remainder term stays below 2^56.
        const uint64_t num = 1000000000ULL * tb.denom, den = (uint64_t)kRate * tb.numer;
        c->ticks_per_frame_q32 = (num / den << 32) + ((num % den) << 32) / den;
    }
    c->route = ShengAudioRouteSpeaker;
    c->voice_mode = 0;
    c->voice_lead_frames = SHENG_AUDIO_VOICE_LEAD_DEF_FRAMES;
    c->rtt_frames = computeVoiceRttFrames(SHENG_AUDIO_VOICE_LEAD_DEF_FRAMES);
    c->active_inflight = kInFlight;
    c->amp_reg7000[0] = CS35_PCM_CTRL_KEEP_BIT;
    c->amp_reg7000[1] = CS35_PCM_CTRL_KEEP_BIT;
    c->amp_vol_qdb[0] = CS35_SPK_VOL_QDB;
    c->amp_vol_qdb[1] = CS35_SPK_VOL_QDB;
    c->amp_gain_code[0] = CS35_PCM_GAIN;
    c->amp_gain_code[1] = CS35_PCM_GAIN;
    c->out_anchor_host = mach_absolute_time();
    c->in_anchor_host = c->out_anchor_host;
    c->version = SHENG_AUDIO_VERSION;
    __atomic_store_n(&c->magic, SHENG_AUDIO_MAGIC, __ATOMIC_RELEASE);
    return true;
}

// [audio-service] peak=: the largest sample magnitude the plug-in's playback (low half) and capture (high half) carried; the boot's test
// tone is not counted.
extern "C" {volatile int32_t native_audio_service[8];}
void notePeak(const int16_t *p, uint32_t count, unsigned shift) {
    int32_t peak = 0;
    for (uint32_t i = 0; i < count; ++i) {const int32_t v = p[i] < 0 ? -p[i] : p[i]; if (v > peak) peak = v;}
    if (peak > 0x7fff) peak = 0x7fff;
    const uint32_t now = (uint32_t)native_audio_service[7], mine = (now >> shift) & 0xffffu;
    if ((uint32_t)peak > mine) native_audio_service[7] = (int32_t)((now & ~(0xffffu << shift)) | (uint32_t)peak << shift);
}

// The frame of the shared timeline that plays now.
uint64_t framesNow() {
    const uint64_t now = mach_absolute_time(), anchor = gAudio.ctl->out_anchor_host;
    // Q16 on both sides: exact to 2^-16 tick, and (now - anchor) << 16 stays in 64 bits for 136 days of 24 MHz ticks.
    return now > anchor ? ((now - anchor) << 16) / (gAudio.ctl->ticks_per_frame_q32 >> 16) : 0;
}

// [audio-sync]: playback resyncs, the least and most drift of playback from its steady lead (frames), capture resyncs.
extern "C" {volatile int32_t native_audio_sync[5] = {0, 0x7fffffff, -0x7fffffff, 0, 0};}
// The DSP answers a buffer once it has copied it into its own queue, so the steady distance between the next period and the play position
// is whatever the run settles at (i534: 200 to 870 frames, not kInFlight periods). Each run takes it once the queue has filled; when the
// DSP's clock and the host's have drifted three periods from it, the next period is set back to it (one click).
constexpr int64_t kDriftLimit = 3 * kPeriodFrames;
int64_t gBaseLead, gBaseCapture;
void syncPlayback() {
    const bool voice = gAudio.appliedVoiceMode != 0;
    const uint32_t settle = 2 * activeInFlight(voice);
    const uint64_t now = framesNow(), played = gAudio.done - gAudio.first;
    const int64_t lead = (int64_t)(gAudio.next * kPeriodFrames) - (int64_t)now;
    if (gAudio.recalLead) {
        if (gAudio.done < gAudio.recalAtDone) return;
        gAudio.recalLead = false;
        gBaseLead = lead;
        native_audio_sync[4] = (int32_t)lead;
        const uint32_t eff = computeLeadFrames(lead, voice);
        gAudio.ctl->lead_frames = eff;
        if (voice) {
            gAudio.ctl->voice_lead_frames = eff;
            gAudio.ctl->rtt_frames = computeVoiceRttFrames(eff);
        }
        return;
    }
    if (played < settle) return;
    if (played == settle) {
        // The DSP takes buffers into a queue of its own before it answers, so a period is taken about gBaseLead before it plays.
        gBaseLead = lead;
        native_audio_sync[4] = (int32_t)lead;
        const uint32_t eff = computeLeadFrames(lead, voice);
        gAudio.ctl->lead_frames = eff;
        if (voice) {
            gAudio.ctl->voice_lead_frames = eff;
            gAudio.ctl->rtt_frames = computeVoiceRttFrames(eff);
        }
        return;
    }
    const int64_t drift = lead - gBaseLead;
    if (drift < native_audio_sync[1]) native_audio_sync[1] = (int32_t)drift;
    if (drift > native_audio_sync[2]) native_audio_sync[2] = (int32_t)drift;
    if (drift > kDriftLimit || drift < -kDriftLimit) {
        gAudio.next = (uint64_t)((int64_t)now + gBaseLead + kPeriodFrames / 2) / kPeriodFrames;
        native_audio_sync[0] = native_audio_sync[0] + 1;
    }
}
// The same for capture: the distance between the capture position and the play position settles once per run; capPos follows when it
// drifts three periods from that.
void syncCapture() {
    const uint32_t settle = 2 * activeInFlight(gAudio.appliedVoiceMode != 0);
    const int64_t gap = (int64_t)framesNow() - (int64_t)gAudio.capPos;
    if (gAudio.capDone < settle) return;
    if (gAudio.capDone == settle) {gBaseCapture = gap; return;}
    if (gap - gBaseCapture > kDriftLimit || gBaseCapture - gap > kDriftLimit) {
        gAudio.capPos = (uint64_t)((int64_t)gAudio.capPos + gap - gBaseCapture);
        native_audio_sync[3] = native_audio_sync[3] + 1;
    }
}

// Sends period n (timeline frames n * kPeriodFrames on) from the playback ring through DSP slot n % kSlots. The ring is not a multiple
// of the period, so a period can wrap; outside the test tone the frames taken are cleared, so a frame the plug-in did not write in time
// plays as silence instead of what the ring held one turn earlier (i531: periods past the ring's end read beyond it).
bool submit(uint64_t n) {
    uint8_t b[GPR_MAX_PACKET];
    const uint32_t slot = (uint32_t)(n % kSlots);
    int16_t *dst = reinterpret_cast<int16_t *>(gAudio.bufferVa + slot * kPeriodBytes);
    const uint32_t at = (uint32_t)((n * kPeriodFrames) % kRingFrames), head = kRingFrames - at < kPeriodFrames ? kRingFrames - at : kPeriodFrames;
    wcCopy(dst, gAudio.out + at * kChannels, head * kChannels * 2);
    if (head < kPeriodFrames) wcCopy(dst + head * kChannels, gAudio.out, (kPeriodFrames - head) * kChannels * 2);
    if (!gAudio.tone && gAudio.appliedRoute == ShengAudioRouteReceiver) {
        /* AU-2 safety belt in PCM domain: top earpiece (slot 0 / amp0) gets mono audio, bottom speaker (slot 1 / amp1) forced 0. */
        for (uint32_t i = 0; i < kPeriodFrames; ++i) {
            const int32_t l = dst[2 * i], r = dst[2 * i + 1];
            const int16_t mono = (r == 0) ? (int16_t)l : (l == 0) ? (int16_t)r : (int16_t)((l + r) >> 1);
            dst[2 * i] = mono;
            dst[2 * i + 1] = 0;
        }
    }
    __asm__ volatile("dsb sy" ::: "memory");
    if (!gAudio.tone) {
        memset(gAudio.out + at * kChannels, 0, head * kChannels * 2);
        if (head < kPeriodFrames) memset(gAudio.out, 0, (kPeriodFrames - head) * kChannels * 2);
        // Late: the audio server is running and had not written the period yet (skip initial priming & inflight-shrink transition).
        uint64_t recent = 0;
        nanoseconds_to_absolutetime(100000000ULL, &recent);
        const bool steady = !gAudio.recalLead && (gAudio.done - gAudio.first) >= activeInFlight(gAudio.appliedVoiceMode != 0);
        if (steady && (gAudio.want & ShengAudioOutputRunning) && mach_absolute_time() - gAudio.ctl->out_written_host < recent &&
            gAudio.ctl->out_written < (n + 1) * kPeriodFrames) {
            gAudio.ctl->out_late = gAudio.ctl->out_late + 1;
            gAudio.ctl->out_underruns = gAudio.ctl->out_underruns + 1;
        }
        // A hole: a period the plug-in had written past that still holds 64 silent frames in a row while sound was playing.
        else if ((gAudio.want & ShengAudioOutputRunning) && gAudio.ctl->out_written >= (n + 1) * kPeriodFrames) {
            uint32_t run = 0, longest = 0, loud = 0;
            for (uint32_t i = 0; i < kPeriodFrames; ++i) {
                const bool quiet = dst[2 * i] == 0 && dst[2 * i + 1] == 0;
                run = quiet ? run + 1 : 0;
                if (run > longest) longest = run;
                if (!quiet) loud++;
            }
            if (longest >= 64 && loud) gAudio.ctl->out_holes = gAudio.ctl->out_holes + 1;
        }
        gAudio.idle.observe(!gAudio.appliedVoiceMode && !gAudio.appliedRoute &&
            __atomic_load_n(&gAudio.ctl->out_written,__ATOMIC_ACQUIRE) >= (n+1)*kPeriodFrames,
            dst,kPeriodFrames*kChannels);
        notePeak(dst, kPeriodFrames * kChannels, 0);
    }
    cacheClean(dst, kPeriodBytes);
    if (!send(b, ar_write(b, sizeof b, kPort, (uint32_t)n, gAudio.dspAddr + slot * kPeriodBytes, gAudio.handle, kPeriodBytes))) return false;
    native_audio_stats[4] = native_audio_stats[4] + 1;
    gAudio.inFlight++;
    return true;
}

bool graphs(uint32_t opcode) {
    uint8_t b[GPR_MAX_PACKET];
    const uint32_t first = opcode == AR_OP_GRAPH_STOP ? AR_SG_PLAY : AR_SG_SPEAKER, second = first == AR_SG_PLAY ? AR_SG_SPEAKER : AR_SG_PLAY;
    const bool a = command(ar_graph_command(b, sizeof b, kPort, ++gAudio.token, opcode, first), b, opcode);
    const bool c = command(ar_graph_command(b, sizeof b, kPort, ++gAudio.token, opcode, second), b, opcode);
    return a && c;
}

void powerUpAmps() {
    Cs35Step steps[CS35_MAX_STEPS];
    Cs35Run run;
    for (unsigned amp = 0; amp < CS35_AMPS; ++amp)
        if (native_audio_stats[6] & (1 << amp)) runProgram(amp, steps, cs35_power_up_program(steps), run);
}

uint32_t gAmpFirst = 0, gAmpDelayMs = 10;   // AUDIO order <1 amps after the graph start | 0 before> [delay ms]
void startOutput(bool resume = false) {
    if (gAudio.running) return;
    // NM-R72 c131 (AU-2): apply target route volume/mute to 0x7000 BEFORE powering amps up so earpiece starts gently at -14 dB.
    if (!gAudio.tone) applyRouteToAmps(gAudio.appliedRoute, false);
    // NM-R50 c10: the I2S endpoint retunes the bit clock when it starts; an amplifier enabled before that loses its PLL lock for good
    // (c9: locked on the PRM clock alone, unlocked as soon as the primary MI2S ran). As Linux does, the clock runs before GLOBAL_EN.
    if (!gAmpFirst) powerUpAmps();
    if (!graphs(AR_OP_GRAPH_PREPARE) || !graphs(AR_OP_GRAPH_START)) {powerDownAmps(); return;}
    if (gAmpFirst) {IOSleep(gAmpDelayMs); powerUpAmps();}
    // The DSP plays the first period at once, so it is the period of the timeline that plays now; the ones queued behind it follow in
    // order. (i533 labelled it kLeadFrames later, so every period was taken before the audio server wrote it: gaps, stutter and pops.)
    ShengAudioControl *c = gAudio.ctl;
    // The plug-in adds each IO context's mix to the ring, so frames left from the last run must not be in it.
    if (!gAudio.tone && !resume) memset(gAudio.out, 0, kRingFrames * kChannels * 2);
    gAudio.idle.zeros = 0;
    gAudio.next = gAudio.done = gAudio.first = (framesNow() + kPeriodFrames - 1) / kPeriodFrames;
    c->out_frames = 0;
    gAudio.inFlight = 0;
    gAudio.statusRead = false;
    gAudio.recalLead = false;
    gAudio.running = true;
    if (!gAudio.tone && gAudio.appliedVoiceMode) {
        if (gAudio.voiceCallSeen) c->pll_restarts = c->pll_restarts + 1;
        else gAudio.voiceCallSeen = true;
    }
    const uint32_t targetInFlight = gAudio.tone ? kInFlight : activeInFlight(gAudio.appliedVoiceMode != 0);
    c->active_inflight = targetInFlight;
    while (gAudio.inFlight < targetInFlight && submit(gAudio.next)) gAudio.next++;
    __atomic_or_fetch(&c->state, ShengAudioOutputRunning, __ATOMIC_ACQ_REL);
    native_audio_stats[14] = native_audio_stats[14] + 1;
}

void stopOutput(bool park = false) {
    if (!gAudio.running) return;
    gAudio.running = false;
    graphs(AR_OP_GRAPH_STOP);
    powerDownAmps();
    if (!park) __atomic_and_fetch(&gAudio.ctl->state, ~ShengAudioOutputRunning, __ATOMIC_ACQ_REL);
    native_audio_stats[14] = native_audio_stats[14] + (1 << 16);
}

extern "C" {volatile int32_t native_mic_capture[8];}
// Asks the DSP to fill capture period n.
bool askCapture(uint64_t n) {
    uint8_t b[GPR_MAX_PACKET];
    const uint32_t slot = (uint32_t)(n % kCapSlots);
    if (!send(b, ar_read(b, sizeof b, kPort, (uint32_t)n, gAudio.dspAddr + kCapOffset + slot * kCapBytes, gAudio.handle, kCapBytes))) return false;
    gAudio.capInFlight++;
    return true;
}

void startInput() {
    if (gAudio.capturing || !gAudio.micReady) return;
    uint8_t b[GPR_MAX_PACKET];
    for (uint32_t sg : kMicUp) command(ar_graph_command(b, sizeof b, kPort, ++gAudio.token, AR_OP_GRAPH_PREPARE, sg), b, AR_OP_GRAPH_PREPARE);
    for (uint32_t sg : kMicUp)
        if (!command(ar_graph_command(b, sizeof b, kPort, ++gAudio.token, AR_OP_GRAPH_START, sg), b, AR_OP_GRAPH_START)) return;
    ShengAudioControl *c = gAudio.ctl;
    gAudio.capPos = framesNow();
    c->in_written = gAudio.capPos;
    c->in_frames = 0;
    memset(gAudio.in, 0, kRingFrames * 2);
    gAudio.capNext = gAudio.capDone = 0;
    gAudio.capInFlight = 0;
    gAudio.capturing = true;
    const uint32_t capTarget = activeInFlight(gAudio.appliedVoiceMode != 0);
    while (gAudio.capInFlight < capTarget && askCapture(gAudio.capNext)) gAudio.capNext++;
    __atomic_or_fetch(&c->state, ShengAudioInputRunning, __ATOMIC_ACQ_REL);
    native_audio_stats[14] = native_audio_stats[14] + (1 << 8);
}

void stopInput() {
    if (!gAudio.capturing) return;
    gAudio.capturing = false;
    uint8_t b[GPR_MAX_PACKET];
    for (uint32_t sg : kMicDown) command(ar_graph_command(b, sizeof b, kPort, ++gAudio.token, AR_OP_GRAPH_STOP, sg), b, AR_OP_GRAPH_STOP);
    __atomic_and_fetch(&gAudio.ctl->state, ~ShengAudioInputRunning, __ATOMIC_ACQ_REL);
    native_audio_stats[14] = native_audio_stats[14] + (1 << 24);
}

// A returned capture buffer goes to the capture ring at the capture position. The DSP fills a buffer with whole frames of its own and may
// return fewer bytes than asked, from an offset into the buffer (i514: 956.6 bytes on average for 960); only those samples are taken, and
// the position advances by them. Copying whole periods put a few stale samples into every short one: the clicks of the recordings.
void captured(const ArAnswer &a) {
    if (gAudio.capInFlight) gAudio.capInFlight--;
    const uint32_t slot = (uint32_t)((a.address - (gAudio.dspAddr + kCapOffset)) / kCapBytes) % kCapSlots;
    const uint32_t offset = a.offset < kCapBytes ? a.offset & ~1u : 0, bytes = a.data_bytes < kCapBytes - offset ? a.data_bytes : kCapBytes - offset;
    const int16_t *src = reinterpret_cast<const int16_t *>(gAudio.bufferVa + kCapOffset + slot * kCapBytes + offset);
    const uint32_t count = bytes / 2;
    syncCapture();
    const uint64_t t = gAudio.capPos;
    for (uint32_t i = 0; i < count; ++i) gAudio.in[(t + i) % kRingFrames] = src[i];
    if (count) notePeak(src, count, 16);
    gAudio.capPos = t + count;
    gAudio.ctl->in_written = gAudio.capPos;
    {
        const uint64_t nowF = framesNow();
        gAudio.ctl->in_lag_frames = nowF > gAudio.capPos ? (uint32_t)(nowF - gAudio.capPos) : 0u;
    }
    if (count < kPeriodFrames) native_audio_sync[3] = native_audio_sync[3] + (1 << 16);
    gAudio.capDone++;
    gAudio.ctl->in_frames = gAudio.ctl->in_frames + count;
    native_mic_capture[3] = native_mic_capture[3] + 1;
    const uint32_t capTarget = activeInFlight(gAudio.appliedVoiceMode != 0);
    if (gAudio.capturing) while (gAudio.capInFlight < capTarget && askCapture(gAudio.capNext)) gAudio.capNext++;
}

void handle(const ArAnswer &a) {
    if (a.opcode == AR_OP_WRITE_DONE) {
        native_audio_stats[5] = native_audio_stats[5] + 1;
        if (a.status) native_audio_stats[1] = (int32_t)a.status;
        if (gAudio.inFlight) gAudio.inFlight--;
        gAudio.done++;
        gAudio.ctl->out_frames = (gAudio.done - gAudio.first) * kPeriodFrames;
        if (gAudio.running) {
            if (!gAudio.tone) syncPlayback();
            const uint32_t targetInFlight = gAudio.tone ? kInFlight : activeInFlight(gAudio.appliedVoiceMode != 0);
            gAudio.ctl->active_inflight = targetInFlight;
            while (gAudio.inFlight < targetInFlight && submit(gAudio.next)) gAudio.next++;
        }
        if (gAudio.running && !gAudio.statusRead && gAudio.done - gAudio.first == 10) {readAmpStatus(); gAudio.statusRead = true;}
    } else if (a.opcode == AR_OP_READ_DONE) {
        captured(a);
    } else if (a.opcode == GPR_OP_BASIC_RESULT && a.status) {
        native_audio_stats[1] = (int32_t)a.status;
    }
}

// One round of serving: the plug-in's start/stop/route/voice requests (ms == 0 only), then one DSP answer.
// Power down the physical output only. Do not impersonate a haptic completion,
// close any input, change HAL ownership, or discard data queued during sleep.
bool parkSpeaker(uint32_t want, uint32_t voice, uint32_t route) {
    auto &idle = gAudio.idle;
    const bool on = (want & ShengAudioOutputRunning) != 0;
    const bool allowed = on && !voice && !route && !gAudio.appliedVoiceMode &&
        !gAudio.appliedRoute && !gAudio.tone && !__atomic_load_n(&gAudio.noPark,__ATOMIC_ACQUIRE);
    if (idle.parked && !on) {
        idle.parked = false;
        __atomic_and_fetch(&gAudio.ctl->state,~ShengAudioOutputRunning,__ATOMIC_ACQ_REL);
        return false;
    }
    if (!allowed) idle.zeros = 0;
    if (!idle.parked && (!allowed || !gAudio.running || idle.zeros < PdxIdle::limit)) return false;
    uint64_t now = framesNow();
    // Mixers may add to an existing range without advancing out_written.
    // Recheck the future window; otherwise a short sound inside an overlap can be missed.
    idle.cursor = now;
    if (!allowed || idle.pending(gAudio.out,kRingFrames,now,
                                 __atomic_load_n(&gAudio.ctl->out_written,__ATOMIC_ACQUIRE))) {
        idle.zeros = 0;
        if (idle.parked) {
            startOutput(true);
            if (gAudio.running) {
                idle.parked = false;
                __atomic_add_fetch(&gAudio.resumes,1u,__ATOMIC_RELAXED);
            }
        }
        return true;
    }
    if (!idle.parked) {
        idle.parked = true;
        idle.parkedMs = nowMs();
        stopOutput(true);
        __atomic_add_fetch(&gAudio.parks,1u,__ATOMIC_RELAXED);
    }
    return true;
}
void serveStep(bool requests) {
    const unsigned seen = gAudio.wake.snapshot();
    if (requests) {
        const uint32_t want = __atomic_load_n(&gAudio.want, __ATOMIC_ACQUIRE);
        const uint32_t wantVoice = __atomic_load_n(&gAudio.wantVoiceMode, __ATOMIC_ACQUIRE);
        const uint32_t wantRoute = __atomic_load_n(&gAudio.wantRoute, __ATOMIC_ACQUIRE);
        if (wantVoice != gAudio.appliedVoiceMode) {
            // AU-4 anti-flutter: during Receiver<->Speaker hot-switch audiomxd briefly stops all streams (~200 ms)
            // before restarting on the new route. Defer voiceMode 1->0 exit while output is stopped in keep-alive
            // (it resets immediately if normal playback starts, or cleanly on stopOutput() after kKeepMs on hangup).
            const bool deferExit = (gAudio.appliedVoiceMode != 0 && wantVoice == 0 &&
                                    gAudio.running && !(want & ShengAudioOutputRunning));
            if (!deferExit) {
                gAudio.appliedVoiceMode = wantVoice;
                if (gAudio.ctl) {
                    gAudio.ctl->voice_mode = wantVoice;
                    gAudio.ctl->active_inflight = activeInFlight(wantVoice != 0);
                    if (wantVoice) {
                        gAudio.ctl->lead_frames = kVoiceLeadMin;
                        gAudio.ctl->voice_lead_frames = kVoiceLeadMin;
                        gAudio.ctl->rtt_frames = computeVoiceRttFrames(kVoiceLeadMin);
                        if (gAudio.running) { gAudio.voiceCallSeen = true; gAudio.recalLead = true; gAudio.recalAtDone = gAudio.done + 4; }
                    } else {
                        gAudio.voiceCallSeen = false;
                        gAudio.ctl->lead_frames = kLeadFrames;
                        if (gAudio.running) { gAudio.recalLead = true; gAudio.recalAtDone = gAudio.done + 4; }
                    }
                }
            }
        }
        if (wantRoute != gAudio.appliedRoute) {
            applyRouteToAmps(wantRoute, gAudio.running);
        }
        // AU-4: Keep output graph & CS35L45 alive while voice/capture is wanted so DTX silence or Receiver<->Speaker
        // hot-switching NEVER triggers stopOutput()->startOutput() / PLL relock; hangup (wantVoice=0, want=0) stops cleanly after kKeepMs.
        const bool voiceKeepAlive = gAudio.running &&
            (wantVoice != 0 || gAudio.capturing || (want & ShengAudioInputRunning) != 0);
        if (parkSpeaker(want,wantVoice,wantRoute)) {gAudio.stopAsked = 0;}
        else if (want & ShengAudioOutputRunning) {gAudio.stopAsked = 0; if (!gAudio.running) startOutput();}
        else if (voiceKeepAlive) {gAudio.stopAsked = 0;}
        else if (gAudio.running && !gAudio.stopAsked) gAudio.stopAsked = nowMs();
        else if (gAudio.running && nowMs() - gAudio.stopAsked >= kKeepMs) {
            gAudio.stopAsked = 0;
            stopOutput();
            if (wantVoice == 0 && gAudio.appliedVoiceMode != 0) {
                gAudio.appliedVoiceMode = 0;
                gAudio.voiceCallSeen = false;
                if (gAudio.ctl) {
                    gAudio.ctl->voice_mode = 0;
                    gAudio.ctl->active_inflight = kInFlight;
                    gAudio.ctl->lead_frames = kLeadFrames;
                }
            }
        }
        if ((want & ShengAudioInputRunning) && !gAudio.capturing) startInput();
        if (!(want & ShengAudioInputRunning) && gAudio.capturing) stopInput();
    }
    ArAnswer a;
    const unsigned waitMs = gAudio.idle.parked ? gAudio.idle.scanMs(nowMs()) : (gAudio.running || gAudio.capturing || !requests ? 100 : 1000);
    if (nextAnswer(a,waitMs,requests,seen)) handle(a);
}

// Serves requests and answers until the end of time; with ms > 0 it returns after ms (the test tone).
void serve(uint32_t ms) {
    const uint64_t end = ms ? nowMs() + ms : 0;
    for (;;) {
        serveStep(!ms);
        if (end && nowMs() >= end) return;
    }
}

void playTone() {
    const unsigned shift = gAudio.atten / 6 > 15 ? 15 : gAudio.atten / 6;
    for (uint32_t i = 0; i < kRingFrames; ++i) gAudio.out[2 * i] = gAudio.out[2 * i + 1] = (int16_t)(kSine[i % 64] >> shift);
    gAudio.tone = true;
    startOutput();
    serve(gAudio.toneMs);
    // Silence through the DSP's queue before the amplifiers power down, so the tone does not end in a click.
    memset(gAudio.out, 0, kRingFrames * kChannels * 2);
    serve(80);
    stopOutput();
    gAudio.tone = false;
    memset(gAudio.out, 0, kRingFrames * kChannels * 2);
    native_audio_service[7] = 0;
    stage(57);
}

// audio bit 8: an unattended check of the iOS output path. At 150 s of uptime one synthetic power button press locks the screen,
// and SpringBoard plays its lock sound through the audio server, the plug-in and this service; [audio-service] then counts the requests.
// NM-R50 c6: the MI2S bit clock. The I2S endpoint does not start it: as Linux's machine driver does (q6prm, PRI_MI2S_IBIT, couple no),
// it is asked from the PRM, sent from the PRM's own port like sheng's macro clock. Without it the amplifiers' PLLs never lock (c5: no sound).
// gPrmI2s: the PRM status (0xff no answer) | clock id << 8 | 1 << 31 when taken.
uint32_t gI2sClockId = 0x10D;   // NM-R50 c13: Q6PRM_LPASS_CLK_ID_SEN_MI2S_IBIT (the speakers are on the senary/LPI I2S2; c12 still asked PRI_MI2S_IBIT 0x100); AUDIO clk <hex> before start
volatile uint32_t gPrmI2s;
bool requestI2sClock() {
    uint8_t b[GPR_MAX_PACKET];
    const uint32_t hz = kRate * 16u * kChannels;
    native_mic_stats[1] = -1;
    const bool ok = command(ar_prm_clock(b, sizeof b, AR_PRM_IID, ++gAudio.token, gI2sClockId, hz), b, AR_OP_PRM_REQUEST);
    const uint32_t st = ok ? 0u : native_mic_stats[1] == -1 ? 0xffu : ((uint32_t)native_mic_stats[1] & 0xffu);
    gPrmI2s = (ok ? 1u << 31 : 0u) | gI2sClockId << 8 | st;
    return ok;
}

// ---- the microphones (NM-R71 c1: ported from sheng; PDX234 stock dtbo has the same WCD938x on the VA/TX SoundWire, reset gpio108,
// L15B rail, TX SWR pins LPI 0/1/2/14, "AMIC3 -> MIC BIAS3" route) ----
// The codec (WCD938x) sits on the TX SoundWire master of the low power audio subsystem. Every LPASS register below (pins, VA and TX
// macros, SoundWire) is unclocked until the DSP's PRM grants the macro and digital codec votes: they are touched only after those succeed.
constexpr uint64_t kLpassTlmm = 0x06e80000ULL, kLpassSlew = 0x07250000ULL + 0xa000, kTxMacro = 0x06ae0000ULL, kVaMacro = 0x06d44000ULL,
    kSwrTx = 0x06d30000ULL;
constexpr unsigned kWcdResetPin = 108;
void micStage(int s) {native_mic_stats[0] = s;}
void micFail(int s) {native_mic_stats[0] = -s;}

// The codec's 1.8 V rail (vreg_l15b_1p8) through active TCS 2 of the apps RSC (0: the WiFi bring-up, 1: the DSP's proxy votes).
bool micRail() {
    // A copy of the command database, held only while the rail is voted (a static copy would sit in the kernel's __DATA).
    constexpr size_t kDbSize = 0x20000;
    struct CmdDbCopy {uint8_t *bytes = static_cast<uint8_t *>(IOMallocData(kDbSize)); ~CmdDbCopy() {if (bytes) IOFreeData(bytes, kDbSize);}} copy;
    uint8_t *const db = copy.bytes;
    if (!db) return false;
    Region dbw, rsc;
    if (!mapRegion(0x81c60000ULL, kDbSize, dbw)) return false;
    for (size_t i = 0; i < kDbSize; i += 4) {const uint32_t w = rd32(dbw.va, (uint32_t)i); memcpy(db + i, &w, 4);}
    QcomRpmhResource res;
    if (qcom_cmd_db_find(db, kDbSize, "ldob15", &res)) return false;
    native_mic_stats[2] = 1;
    if (!mapRegion(0x17a20000ULL, 0x10000, rsc)) return false;
    const QcomRscLayout layout = qcom_rsc_layout(rd32(rsc.va, 0));
    AppsSmmuLock tcsOwner;   // TCS 2 is shared with the USB rails
    auto send = [&](uint32_t address, uint32_t value) {
        QcomRpmhWrite writes[16];
        const unsigned n = qcom_rpmh_active_request(&layout, 2, &address, &value, 1, writes, 16);
        for (unsigned i = 0; i < n; ++i) wr32(rsc.va, 0xd00 + writes[i].offset, writes[i].value);
        IOSleep(2);
        const unsigned m = qcom_rpmh_finish(&layout, 2, writes, 16);
        for (unsigned i = 0; i < m; ++i) wr32(rsc.va, 0xd00 + writes[i].offset, writes[i].value);
    };
    send(res.address + 8, 7);       // high power mode
    send(res.address, 1800);
    send(res.address + 4, 1);
    native_mic_stats[2] = 3;
    return true;
}

// The PRM commands go out from the PRM's own port, as its client sends them (i504: from our port the first vote was refused with status 1).
// [1] the three results: status of the macro vote | digital codec vote << 8 | clock request << 16 (0xff: no answer).
bool micPrm() {
    uint8_t b[GPR_MAX_PACKET];
    uint32_t statuses = 0;
    auto run = [&](uint32_t n) {
        native_mic_stats[1] = -1;
        const bool done = command(n, b, AR_OP_PRM_REQUEST);
        return done ? 0u : native_mic_stats[1] == -1 ? 0xffu : ((uint32_t)native_mic_stats[1] & 0xffu ? (uint32_t)native_mic_stats[1] & 0xffu : 0xfeu);
    };
    statuses |= run(ar_prm_vote(b, sizeof b, AR_PRM_IID, ++gAudio.token, AR_HW_MACRO, 1));
    statuses |= run(ar_prm_vote(b, sizeof b, AR_PRM_IID, ++gAudio.token, AR_HW_DCODEC, 1)) << 8;
    // The TX core clock: 19.2 MHz "couple no" as the macro drivers ask, else 9.6 MHz, else attribute 0 (i505 refused the first with 1).
    // [1] bits 31:24 say which one the DSP took (1 to 3, 0 none).
    static const struct {uint32_t hz, attribute;} clocks[] = {{19200000, 1}, {9600000, 1}, {19200000, 0}};
    uint32_t taken = 0, clock = 0;
    for (unsigned i = 0; i < 3 && !taken; ++i) {
        clock = run(ar_prm_clock_attr(b, sizeof b, AR_PRM_IID, ++gAudio.token, AR_CLK_TX_CORE_MCLK, clocks[i].hz, clocks[i].attribute));
        if (!clock) taken = i + 1;
    }
    statuses |= clock << 16 | taken << 24;
    native_mic_stats[1] = (int32_t)statuses;
    return (statuses & 0xffffu) == 0;   // register access needs the two votes; the clock only drives the bus
}

// SoundWire command FIFO of the TX master (v2.0 layout).
struct Swr {Region r; uint8_t id;};
Swr gSwr;
bool gMicUp; uint8_t gMicDev; uintptr_t gMicTx;   // NM-R71 c1
Region gTxMap;   // NM-R71 c4: keeps the TX macro mapped after micBringUp returns (c1-c3 kept only its address: micscan panicked)
uint32_t swrPack(uint8_t data, uint8_t dev, uint8_t id, uint16_t reg) {return reg | (uint32_t)id << 16 | (uint32_t)dev << 20 | (uint32_t)data << 24;}
uint8_t nextId() {gSwr.id = gSwr.id < 14 ? gSwr.id + 1 : 0; return gSwr.id;}
bool swrWrite(uint8_t dev, uint16_t reg, uint8_t value) {
    for (unsigned i = 0; i < 100 && ((rd32(gSwr.r.va, 0x5050) >> 8) & 0x1f) >= 8; ++i) IODelay(50);
    wr32(gSwr.r.va, 0x5020, swrPack(value, dev, nextId(), reg));
    return true;
}
bool swrRead(uint8_t dev, uint16_t reg, uint8_t *value) {
    const uint8_t id = nextId();
    wr32(gSwr.r.va, 0x5024, swrPack(1, dev, id, reg));
    for (unsigned i = 0; i < 200; ++i) {
        if ((rd32(gSwr.r.va, 0x5050) >> 16) & 0x1f) {
            const uint32_t v = rd32(gSwr.r.va, 0x5040);
            if (((v >> 8) & 0xf) == id) {*value = (uint8_t)v; return true;}
            wr32(gSwr.r.va, 0x308, 1);   // flush and give up on a stale answer
            break;
        }
        IODelay(50);
    }
    native_mic_stats[14] = native_mic_stats[14] + 1;
    return false;
}

// The capture stream of one microphone (the board's "Mic1" route: AMIC3 on micbias 3 into ADC2, slave data port 1 channel 2, master
// port 2, TX decimator 0 from SWR_MIC1, codec DMA TX3) for audio bit 2, run for about two seconds: [0] stage (positive progress,
// negative the failing step), [1] last DSP status, [2] periods asked, [3] periods returned, [4] bytes, [5] peak, [6] mean absolute value,
// [7] non-zero samples
bool swrUpdate(uint8_t dev, uint16_t reg, uint8_t mask, uint8_t value) {
    uint8_t v = 0;
    if (!swrRead(dev, reg, &v)) return false;
    return swrWrite(dev, reg, (uint8_t)((v & ~mask) | (value & mask)));
}
void capStage(int s) {native_mic_capture[0] = s;}
// NM-R71 c3: the inputs of TX decimator 0. 0: AMIC3 through SWR_MIC1 (c1/c2); 1-4: the LPASS digital mics DMIC0-3 through MSM_DMIC
// (Sony mixer_paths: handset mic = TX DMIC MUX2 DMIC1, second mic DMIC3; Linux lpass-tx-macro: CFG0 bits 7:4 the DMIC mux, CFG1 bits 1:0
// 0 = MSM_DMIC, TX0_TX_PATH_CFG0 bit 7 the DMIC select). [16]: the board's main mic, DMIC1; AUDIO micsel <0-4> changes it live.
extern "C" {volatile int32_t native_mic_dmic[24];}
volatile uint32_t gMicSel = 2;
// NM-R71 c7: decimator 0's digital gain, TX0_TX_VOL_CTL (0x40C): signed dB, -84..+40, reset 0 (Sony mixer value 84 = 0 dB too).
// Written after the decimator is enabled, as lpass-tx-macro does; AUDIO micgain <dB> changes it live.
volatile int32_t gMicGain = 24;   // NM-R71 c8: +24 dB (c7 sweep: speech peak ~270 at 0 dB -> ~4000, -18 dBFS)
void micInput(uintptr_t tx, uint32_t sel) {
    if (!sel) {
        wr32(tx, 0x100, (rd32(tx, 0x100) & ~0xffu) | 2);
        wr32(tx, 0x104, (rd32(tx, 0x104) & ~3u) | 1);
        wr32(tx, 0x404, rd32(tx, 0x404) & ~0x80u);
    } else {
        wr32(tx, 0x100, (rd32(tx, 0x100) & ~0xffu) | (sel & 0xfu) << 4);
        wr32(tx, 0x104, rd32(tx, 0x104) & ~3u);
        wr32(tx, 0x404, rd32(tx, 0x404) | 0x80u);
    }
    native_mic_dmic[16] = (int32_t)sel;
}
bool captureTest(uintptr_t tx, bool boot);
bool micStream(uint8_t dev, uintptr_t tx, uintptr_t m) {
    capStage(1);
    // Codec start (the codec driver's io_init), with the hardware's 1 ms and 10 ms waits.
    bool ok = swrUpdate(dev, 0x3103, 0x0e, 0x0e) && swrUpdate(dev, 0x3103, 0x80, 0x80);
    IOSleep(1);
    ok = ok && swrUpdate(dev, 0x3103, 0x40, 0x40);
    IOSleep(1);
    ok = ok && swrUpdate(dev, 0x312a, 0x10, 0) && swrUpdate(dev, 0x3029, 0xf0, 0x80) && swrUpdate(dev, 0x3001, 0x80, 0x80) &&
         swrUpdate(dev, 0x3001, 0x40, 0x40);
    IOSleep(10);
    ok = ok && swrUpdate(dev, 0x3001, 0x40, 0) && swrUpdate(dev, 0x345b, 0x02, 0x02) && swrUpdate(dev, 0x31e1, 0xff, 0x14) &&
         swrUpdate(dev, 0x31df, 0x1f, 0x08);
    static const uint8_t fb[5] = {0x55, 0x44, 0x11, 0, 0};
    for (unsigned i = 0; i < 5 && ok; ++i) ok = swrWrite(dev, (uint16_t)(0x34d0 + i), fb[i]);
    for (uint16_t r : (const uint16_t[]){0x306b, 0x306e, 0x3071, 0x3074}) ok = ok && swrUpdate(dev, r, 0xe0, 0xe0);
    ok = ok && swrUpdate(dev, 0x308f, 0x01, 0);
    if (!ok) {capStage(-1); return false;}
    capStage(2);
    // Micbias 3 at 2.75 V, then on; ADC2 from INP3 (AMIC3); the ADC clocks; ADC2 request in normal mode; ADC2 gain 18 (of 20; recordings
    // at 10 were quiet, i533).
    // NM-R71 c3: micbias 3 at 1.8 V (stock dtbo micbias1-4 1800 mV; it also powers DMIC0/1), and micbias 1 at 1.8 V on (DMIC2/3).
    ok = swrUpdate(dev, 0x3022, 0x3f, 0x10) && swrUpdate(dev, 0x3022, 0xc0, 0x40);
    native_mic_dmic[15] = ok ? 1 : -1;
    ok = swrUpdate(dev, 0x3025, 0x3f, 0x10) && swrUpdate(dev, 0x3409, 0xf0, 0xf0) && swrUpdate(dev, 0x3408, 0x10, 0x10) &&
         swrUpdate(dev, 0x3417, 0x01, 0x01) && swrUpdate(dev, 0x3025, 0xc0, 0x40) && swrUpdate(dev, 0x3127, 0x80, 0x80) &&
         swrUpdate(dev, 0x3408, 0x18, 0x18) && swrUpdate(dev, 0x3457, 0x03, 0x02) && swrUpdate(dev, 0x300f, 0x20, 0x20) &&
         swrUpdate(dev, 0x3410, 0xf0, 0x30) && swrUpdate(dev, 0x3409, 0x20, 0x20) && swrUpdate(dev, 0x300f, 0x20, 0) &&
         swrUpdate(dev, 0x300f, 0x1f, 18);
    if (!ok) {capStage(-2); return false;}
    capStage(3);
    // Slave data port 1 (ADC1/ADC2), channel 2, both banks: isochronous normal mode, 1 bit per sample, sample interval 2, offsets 0,
    // horizontal start and stop 15, lane 2; then prepare and enable the channel.
    for (uint16_t bank = 0; bank <= 0x10 && ok; bank += 0x10)
        ok = swrWrite(dev, (uint16_t)(0x122 + bank), 1) && swrWrite(dev, (uint16_t)(0x123 + bank), 0) && swrWrite(dev, (uint16_t)(0x124 + bank), 0) &&
             swrWrite(dev, (uint16_t)(0x125 + bank), 0) && swrWrite(dev, (uint16_t)(0x126 + bank), 0xff) && swrWrite(dev, (uint16_t)(0x128 + bank), 2);
    ok = ok && swrWrite(dev, 0x102, 0) && swrWrite(dev, 0x103, 0) && swrWrite(dev, 0x105, 0x02);
    for (uint16_t bank = 0; bank <= 0x10 && ok; bank += 0x10) ok = swrWrite(dev, (uint16_t)(0x120 + bank), 0x02);
    if (!ok) {capStage(-3); return false;}
    // Master data port 2 in both banks: sample interval 1 (the device tree's value), offsets 0, lane 2, horizontal 0 to 15, word length 1,
    // channel 2 enabled.
    for (uint32_t bank = 0; bank < 2; ++bank) {
        wr32(m, 0x1224 + 0x40 * bank, 0x01u | 0x02u << 24);
        wr32(m, 0x1228 + 0x40 * bank, 0x02);
        wr32(m, 0x1234 + 0x40 * bank, 0xf0);
    }
    wr32(m, 0x122c, 0);
    capStage(4);
    // TX macro decimator 0: 48 kHz, 150 Hz high-pass, clock on, muted until the path settles; its input is gMicSel (NM-R71 c3).
    wr32(tx, 0x404, (rd32(tx, 0x404) & ~(3u << 5 | 3u << 1)) | 2u << 5);
    micInput(tx, gMicSel);
    wr32(tx, 0x400, (rd32(tx, 0x400) & ~0x3fu) | 4 | 0x10);
    wr32(tx, 0x400, rd32(tx, 0x400) | 0x20);
    wr32(tx, 0x40c, (uint32_t)gMicGain & 0xffu);   // NM-R71 c7: gain after the decimator is on
    capStage(5);
    // The DSP's capture graphs.
    uint8_t b[GPR_MAX_PACKET];
    const ArFormat f = {kRate, 16, 1};
    if (!command(ar_open_mic_device(b, sizeof b, kPort, ++gAudio.token), b, AR_OP_GRAPH_OPEN)) {capStage(-6); return false;}
    if (!command(ar_config_mic_device(b, sizeof b, kPort, ++gAudio.token, &f, 1), b, AR_OP_SET_CFG)) {capStage(-7); return false;}
    if (!command(ar_open_capture_stream(b, sizeof b, kPort, ++gAudio.token), b, AR_OP_GRAPH_OPEN)) {capStage(-8); return false;}
    if (!command(ar_config_capture_stream(b, sizeof b, kPort, ++gAudio.token, &f), b, AR_OP_SET_CFG)) {capStage(-9); return false;}
    return captureTest(tx, true);
}

// NM-R71 c3: the capture test, also run again by AUDIO micscan. 200 periods (2 s) in five windows of 40, decimator 0's input rotated
// over AMIC3 (SWR_MIC1) and DMIC0-3; per window (the first 10 periods skipped for settling) the peak, mean and non-zero samples go to
// native_mic_dmic[0..4] / [5..9] / [10..14]; the input then returns to gMicSel.
bool captureTest(uintptr_t tx, bool boot) {
    uint8_t b[GPR_MAX_PACKET];
    for (uint32_t sg : kMicUp)
        if (!command(ar_graph_command(b, sizeof b, kPort, ++gAudio.token, AR_OP_GRAPH_PREPARE, sg), b, AR_OP_GRAPH_PREPARE) && boot) {capStage(-10); return false;}
    for (uint32_t sg : kMicUp)
        if (!command(ar_graph_command(b, sizeof b, kPort, ++gAudio.token, AR_OP_GRAPH_START, sg), b, AR_OP_GRAPH_START)) {capStage(-11); return false;}
    capStage(6);
    micInput(tx, 0);
    IOSleep(300);
    wr32(tx, 0x400, rd32(tx, 0x400) & ~0x10u);   // unmute after the analog path's settling time
    // Read 200 periods (2 s) through four buffers in the second half of the DSP buffer.
    uint64_t sum = 0, samples = 0;
    int32_t peak = 0, nonzero = 0;
    uint32_t asked = 0, back = 0;
    uint64_t wsum = 0, wsamples = 0;
    for (unsigned i = 0; i < 15; ++i) native_mic_dmic[i] = 0;
    native_mic_capture[4] = 0;
    auto ask = [&](uint32_t n) {
        const uint32_t slot = n % kCapSlots;
        if (send(b, ar_read(b, sizeof b, kPort, n, gAudio.dspAddr + kCapOffset + slot * kCapBytes, gAudio.handle, kCapBytes))) {++asked; native_mic_capture[2] = (int32_t)asked;}
    };
    for (uint32_t n = 0; n < 4; ++n) ask(n);
    while (back < 200) {
        ArAnswer a;
        if (!nextAnswer(a, 1000)) {capStage(-12); break;}
        if (a.opcode == AR_OP_READ_DONE) {
            native_mic_capture[1] = (int32_t)a.status;
            const uint32_t slot = (uint32_t)((a.address - (gAudio.dspAddr + kCapOffset)) / kCapBytes) % kCapSlots;
            const int16_t *p = reinterpret_cast<const int16_t *>(gAudio.bufferVa + kCapOffset + slot * kCapBytes);
            const uint32_t count = (a.data_bytes ? a.data_bytes : kCapBytes) / 2;
            const uint32_t w = back / 40 < 5 ? back / 40 : 4;
            const bool counted = back % 40 >= 10;
            for (uint32_t i = 0; i < count && i < kPeriodFrames; ++i) {
                const int32_t v = p[i] < 0 ? -p[i] : p[i];
                sum += (uint32_t)v; ++samples;
                if (v > peak) peak = v;
                if (v) ++nonzero;
                if (counted) {
                    wsum += (uint32_t)v; ++wsamples;
                    if (v > native_mic_dmic[w]) native_mic_dmic[w] = v;
                    if (v) native_mic_dmic[10 + w] = native_mic_dmic[10 + w] + 1;
                }
            }
            if (counted) native_mic_dmic[5 + w] = (int32_t)(wsum / wsamples);
            native_mic_capture[3] = (int32_t)++back;
            if (back % 40 == 0 && back < 200) {micInput(tx, back / 40); wsum = wsamples = 0;}
            native_mic_capture[4] = native_mic_capture[4] + (int32_t)a.data_bytes;
            native_mic_capture[5] = peak;
            native_mic_capture[6] = samples ? (int32_t)(sum / samples) : 0;
            native_mic_capture[7] = nonzero;
            if (asked < 200) ask(asked);
        } else if (a.opcode == GPR_OP_BASIC_RESULT && a.status) {
            native_mic_capture[1] = (int32_t)a.status;
        }
    }
    for (uint32_t sg : kMicDown) command(ar_graph_command(b, sizeof b, kPort, ++gAudio.token, AR_OP_GRAPH_STOP, sg), b, AR_OP_GRAPH_STOP);
    micInput(tx, gMicSel);
    if (native_mic_capture[0] > 0) capStage(7);
    if (boot) gAudio.micReady = native_mic_capture[0] == 7;
    return native_mic_capture[0] == 7;
}

bool micBringUp() {
    const uint64_t t0 = nowMs();
    micStage(1);
    if (!micRail()) {micFail(1); return false;}
    // The codec out of reset (active low).
    Region reset;
    if (!mapRegion(kTlmm + tb_tlmm_ctl(kWcdResetPin), 0x1000, reset)) {micFail(2); return false;}
    wr32(reset.va, 4, 0);
    wr32(reset.va, 0, 1u << 9 | 7u << 6);   // GPIO, output, 16 mA
    IOSleep(20);
    wr32(reset.va, 4, 1u << 1);
    IOSleep(20);
    micStage(3);
    bool prmOk = false;
    for (unsigned tries = 0; tries < 5 && !prmOk; ++tries) {
        if (tries) IOSleep(200);
        prmOk = micPrm();
    }
    if (!prmOk) {micFail(3); return false;}
    micStage(4);
    // TX SoundWire pins: clock gpio0, data gpio1/2/14 (function 1, 2 mA, data with bus hold), slew rate 1.
    Region lpi, slew;
    if (!mapRegion(kLpassTlmm, 0xf000, lpi) || !mapRegion(kLpassSlew & ~0xfffULL, 0x1000, slew)) {micFail(4); return false;}
    static const struct {unsigned pin, slew; uint32_t pull;} pins[] = {{0, 0, 0}, {1, 2, 2}, {2, 4, 2}, {14, 6, 2}};
    uint32_t sv = rd32(slew.va, (uint32_t)(kLpassSlew & 0xfff));
    for (auto &p : pins) {
        wr32(lpi.va, p.pin * 0x1000, 1u << 2 | p.pull);
        sv = (sv & ~(3u << p.slew)) | 1u << p.slew;
    }
    wr32(slew.va, (uint32_t)(kLpassSlew & 0xfff), sv);
    // NM-R71 c3: the digital mic pads as the stock dtbo's dmic01/dmic23 active states: clocks gpio6/8 function 1, 2 mA, output high;
    // data gpio7/9 function 1, 2 mA, input, no pull (lpass-lpi: cfg pull 1:0, function 5:2, strength 8:6, OE 9; value bit 1 out).
    for (unsigned clk : (const unsigned[]){6u, 8u}) {
        wr32(lpi.va, clk * 0x1000 + 4, 2);
        wr32(lpi.va, clk * 0x1000, 1u << 2 | 1u << 9);
        wr32(lpi.va, (clk + 1) * 0x1000, 1u << 2);
    }
    micStage(5);
    // VA macro frame sync generator (the TX macro's fsgen), then the TX macro MCLK and its SoundWire clock with a reset pulse.
    Region va, tx;
    if (!mapRegion(kVaMacro, 0x1000, va) || !mapRegion(kTxMacro, 0x1000, tx)) {micFail(5); return false;}
    wr32(va.va, 0x0, rd32(va.va, 0x0) | 1);
    wr32(va.va, 0x4, rd32(va.va, 0x4) | 3);
    wr32(va.va, 0x4, (rd32(va.va, 0x4) & ~2u) | 1);
    wr32(va.va, 0x80, rd32(va.va, 0x80) | 2);
    // NM-R71 c3: the DMIC0/1 and DMIC2/3 clocks (VA TOP_CSR DMIC0/1_CTL, which downstream lpass-cdc also drives for TX DMICs): all DMICs
    // out of reset (DMIC_CFG bit 7), divider 8 (19.2 MHz / 2.4 MHz, the dtbo's qcom,tx-dmic-sample-rate; CLK_SEL 3:1 = 4), enable.
    wr32(va.va, 0x94, rd32(va.va, 0x94) & ~0x80u);
    for (uint32_t r : (const uint32_t[]){0x84u, 0x88u}) {
        wr32(va.va, r, (rd32(va.va, r) & ~0xeu) | 4u << 1);
        wr32(va.va, r, rd32(va.va, r) | 1);
    }
    native_mic_dmic[17] = (int32_t)rd32(va.va, 0x84);
    native_mic_dmic[18] = (int32_t)rd32(va.va, 0x88);
    native_mic_dmic[19] = (int32_t)rd32(va.va, 0x94);
    native_mic_dmic[20] = (int32_t)rd32(lpi.va, 0x6000);
    native_mic_dmic[21] = (int32_t)rd32(lpi.va, 0x7000);
    native_mic_dmic[22] = (int32_t)rd32(lpi.va, 0x8000);
    native_mic_dmic[23] = (int32_t)rd32(lpi.va, 0x9000);
    // On SM8550 the VA macro also gates the SoundWire master clock (its SWR control, reset pulse around the enable) and sets the mic
    // clock dividers to 1; i508 started the master with only the TX macro's gate and the master took no writes.
    for (uint32_t r = 0xd0; r <= 0xd8; r += 4) wr32(va.va, r, (rd32(va.va, r) & ~0xeeu) | 0xccu);
    wr32(va.va, 0x8, rd32(va.va, 0x8) | 2);
    wr32(va.va, 0x8, rd32(va.va, 0x8) | 1);
    wr32(va.va, 0x8, rd32(va.va, 0x8) & ~2u);
    wr32(tx.va, 0x90, rd32(tx.va, 0x90) | 1);
    wr32(tx.va, 0x0, rd32(tx.va, 0x0) | 1);
    wr32(tx.va, 0x4, rd32(tx.va, 0x4) | 1);
    wr32(tx.va, 0x8, rd32(tx.va, 0x8) | 2);
    wr32(tx.va, 0x8, rd32(tx.va, 0x8) | 1);
    wr32(tx.va, 0x8, rd32(tx.va, 0x8) & ~2u);
    native_mic_stats[10] = (int32_t)rd32(tx.va, 0x0);
    native_mic_stats[11] = (int32_t)rd32(va.va, 0x0);
    micStage(6);
    // The TX SoundWire master as the bus driver starts it: 50 rows x 16 columns, auto enumeration, no-ping limit, CPU execution
    // environment, clock start, 7 command retries, enable, pulse interrupts.
    if (!mapRegion(kSwrTx, 0x10000, gSwr.r)) {micFail(6); return false;}
    const uintptr_t m = gSwr.r.va;
    native_mic_stats[3] = (int32_t)rd32(m, 0x00);
    if ((rd32(m, 0x00) >> 24) != 2) {micFail(7); return false;}
    wr32(m, 0x008, 1);          // soft reset, as the bus driver does before it starts the master again
    IOSleep(1);
    wr32(m, 0x101c, 1u << 3 | 7u);
    wr32(m, 0x500, 1);
    wr32(m, 0x1048, (rd32(m, 0x1048) & ~(0x1fu << 17)) | 0x1fu << 17);
    wr32(m, 0x018, 1);
    wr32(m, 0x5060, 1);
    wr32(m, 0x314, 7u | 1u << 31);
    wr32(m, 0x004, 1);
    wr32(m, 0x004, 2);
    wr32(m, 0x5008, 0xffffffffu);
    wr32(m, 0x5004, 0x1ffff);
    wr32(m, 0x004, 3);
    for (unsigned i = 0; i < 500 && !(rd32(m, 0x5064) & 1); ++i) IOSleep(1);
    {
        const uint32_t txr[4] = {0x0, 0x4, 0x8, 0x90}, var[3] = {0x0, 0x8, 0x80}, mr[7] = {0x4, 0x18, 0x1044, 0x104c, 0x5060, 0x5064, 0x5000};
        unsigned k = 0;
        for (uint32_t r : txr) native_mic_regs[k++] = rd32(tx.va, r);
        for (uint32_t r : var) native_mic_regs[k++] = rd32(va.va, r);
        for (uint32_t r : mr) native_mic_regs[k++] = rd32(m, r);
        native_mic_regs[k++] = rd32(lpi.va, 0);
        native_mic_regs[k++] = rd32(slew.va, (uint32_t)(kLpassSlew & 0xfff));
    }
    native_mic_stats[4] = (int32_t)rd32(m, 0x5064);
    native_mic_stats[13] = (int32_t)rd32(m, 0x100);
    micStage(7);
    // The codec attaches and is enumerated (device number 1).
    uint32_t slaves = 0;
    for (unsigned i = 0; i < 200 && !((slaves = rd32(m, 0x1090)) & 0x3fffcu); ++i) IOSleep(5);
    native_mic_stats[5] = (int32_t)slaves;
    native_mic_stats[12] = (int32_t)rd32(m, 0x5000);
    native_mic_stats[6] = (int32_t)rd32(m, 0x530 + 8);
    native_mic_stats[7] = (int32_t)rd32(m, 0x534 + 8);
    if (!(slaves & 0x3fffcu)) {micFail(8); return false;}
    unsigned dev = 1;
    while (dev < 11 && ((slaves >> (2 * dev)) & 3) == 0) ++dev;
    micStage(8);
    uint8_t efuse = 0, id0 = 0, id1 = 0;
    if (swrRead((uint8_t)dev, 0x34b0, &efuse)) native_mic_stats[8] = efuse;
    if (swrRead((uint8_t)dev, 0x50, &id0) && swrRead((uint8_t)dev, 0x51, &id1)) native_mic_stats[9] = id0 | id1 << 8;   // SCP_DevId_0/1
    native_mic_stats[15] = (int32_t)(nowMs() - t0);
    micStage(9);
    gTxMap = tx; gMicDev = (uint8_t)dev; gMicTx = gTxMap.va;
    micStream((uint8_t)dev, tx.va, m);
    return true;
}

// NM-R50 c9: requests the USB command leaves for the audio thread (it owns the DSP's answers). gReq: op << 24 | argument.
// op 1: PRM hardware vote (1 LPASS core macros, 2 digital codec); op 2: the I2S bit clock (gI2sClockId) and the speaker endpoint's
// configuration again (pdx_ar_lpaif / pdx_ar_i2s_intf / pdx_ar_i2s_sd), between tones. gReqStat: seq << 24 | op << 16 | results.
volatile uint32_t gReq, gReqStat, gReqSeq;
volatile uint32_t gMicBoot = 1;   // NM-R71 c1
uint32_t prmStatus(bool ok) {return ok ? 0u : native_mic_stats[1] == -1 ? 0xffu : ((uint32_t)native_mic_stats[1] & 0xffu);}
void runRequest(uint32_t req) {
    uint8_t b[GPR_MAX_PACKET];
    const uint32_t op = req >> 24, arg = req & 0xffffffu;
    uint32_t res = 0;
    if (op == 1) {
        native_mic_stats[1] = -1;
        const bool ok = command(ar_prm_vote(b, sizeof b, AR_PRM_IID, ++gAudio.token, arg, 1), b, AR_OP_PRM_REQUEST);
        res = (ok ? 0x8000u : 0u) | prmStatus(ok);
    } else if (op == 2 && !gAudio.running) {
        const bool clk = requestI2sClock();
        const ArFormat f = {kRate, 16, kChannels};
        native_mic_stats[1] = -1;
        const bool cfg = command(ar_config_speaker_device(b, sizeof b, kPort, ++gAudio.token, &f), b, AR_OP_SET_CFG);
        res = (clk ? 0x8000u : 0u) | (cfg ? 0x4000u : 0u) | (gPrmI2s & 0x3fu) << 8 | prmStatus(cfg);
    } else if (op == 3 && !gAudio.running && !gAudio.capturing) {   // NM-R71 c1: AUDIO mic: bring the microphone up, or test it again
        if (!gMicUp) gMicUp = micBringUp();
        else if (!gAudio.micReady && gMicDev) micStream(gMicDev, gMicTx, gSwr.r.va);
        else if ((arg & 1) && gMicTx) captureTest(gMicTx, false);   // NM-R71 c3: AUDIO micscan
        res = (gMicUp ? 0x8000u : 0u) | (gAudio.micReady ? 0x4000u : 0u) | ((uint32_t)native_mic_capture[0] & 0xffu);
    } else res = 0xeeeeu;
    gReqStat = (++gReqSeq & 0xffu) << 24 | op << 16 | res;
}

// NM-R50 c12: the CS35L45 pair is on the LPASS island's I2S2 (stock sen_mi2s_pinctrl: LPI gpio 10 sck, 11 ws, 15 sd0, 16 sd1, func1,
// no bias, 2 mA), played through the I2S endpoint of LPAIF type 2, interface 0. c11: the PLLs lock (and the speakers sound) only once
// these pads leave their GPIO function. The LPI TLMM is reached with the LPASS core and digital codec votes held, as Linux's pinctrl does.
volatile uint32_t gLpiCfg;   // pin 10's configuration after the setup, | 1 << 31 when both votes were taken
void setupLpiPins() {
    uint8_t b[GPR_MAX_PACKET];
    bool votes = true;
    for (uint32_t block = 1; block <= 2; ++block)
        votes = command(ar_prm_vote(b, sizeof b, AR_PRM_IID, ++gAudio.token, block, 1), b, AR_OP_PRM_REQUEST) && votes;
    static const unsigned pins[] = {10, 11, 15, 16};
    uint32_t cfg10 = 0;
    for (unsigned pin : pins) {
        Region r;
        if (!mapRegion(0x06e80000ULL + pin * 0x1000ULL, 0x1000, r)) continue;
        const uint32_t v = (rd32(r.va, 0) & ~0x3ffu) | 1u << 2;   // pull 0 (bias-disable), func1, drive 2 mA (0), output enable off
        wr32(r.va, 0, v);
        if (pin == 10) cfg10 = rd32(r.va, 0);
    }
    gLpiCfg = (votes ? 1u << 31 : 0u) | cfg10;
}

bool openGraphs() {
    uint8_t b[GPR_MAX_PACKET];
    if (!requestI2sClock()) {fail(59); return false;}
    setupLpiPins();
    const ArFormat f = {kRate, 16, kChannels};
    if (!command(ar_open_speaker_device(b, sizeof b, kPort, ++gAudio.token), b, AR_OP_GRAPH_OPEN)) {fail(54); return false;}
    if (!command(ar_config_speaker_device(b, sizeof b, kPort, ++gAudio.token, &f), b, AR_OP_SET_CFG)) {fail(55); return false;}
    if (!command(ar_open_playback_stream(b, sizeof b, kPort, ++gAudio.token), b, AR_OP_GRAPH_OPEN)) {fail(56); return false;}
    if (!command(ar_config_playback_stream(b, sizeof b, kPort, ++gAudio.token, &f), b, AR_OP_SET_CFG)) {fail(57); return false;}
    if (!command(ar_config_playback_shmem(b, sizeof b, kPort, ++gAudio.token, &f), b, AR_OP_SET_CFG)) {fail(58); return false;}
    if (!command(ar_map(b, sizeof b, kPort, ++gAudio.token, gAudio.dspAddr, kBufferBytes), b, AR_OP_MEM_MAP)) {fail(53); return false;}
    return true;
}

// PDX234: a tone asked over USB (ms), 0 for none; the thread looks every 200 ms.
volatile uint32_t gToneReq;

bool publishService() {
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) return false;
    native_audio_service_static_init();
    if (OSMetaClass::postModLoad(handle)) return false;
    sheng_audio_service_start();
    return true;
}

void audioThread(void *, wait_result_t) {
    thread_set_thread_name(current_thread(), "audio");
    const uint64_t start = nowMs();
    stage(10);
    if (!setupBuffer()) {fail(10); return;}
    sub(1030);
    if (!setupShared()) {fail(12); return;}
    sub(1031);
    if (!gNoSmmu && !setupSmmu()) {fail(11); return;}
    sub(1099);
    if (gMaxStage && gMaxStage < 20) {stage(19); return;}   // stopped by request after step 10
    stage(20);
    if (!setupPins()) {fail(20); return;}
    if (gMaxStage && gMaxStage < 30) {stage(29); return;}
    stage(30);
    if (!setupClocks()) {fail(30); return;}
    if (!setupBus(0)) {fail(31); return;}
    if (gMaxStage && gMaxStage < 40) {stage(39); return;}
    stage(40);
    if (!setupAmps()) {fail(40); return;}
    if (gMaxStage && gMaxStage < 50) {stage(49); return;}
    stage(50);
    if (!gAudio.channel) {fail(50); return;}
    // Retry only idempotent DSP discovery before opening any graphs.
    for(unsigned attempt=0;;++attempt){
        if(waitUp(attempt?10000:60000)){
            stage(51);
            if(dspReady())break;
        }else fail(51);
        if(attempt==2)return;
        IOSleep(500u<<attempt);
    }
    stage(52);
    if (!openGraphs()) return;
    stage(56);
    if (gMicBoot) gMicUp = micBringUp();   // NM-R71 c1: as sheng's audio bit 2, before the service goes live
    // NM-R50 c14: the service the audio server plug-in opens; its rings are the ones set up above. Without it (rare) the USB tone still works.
    const bool published = publishService();
    __atomic_store_n(&gAudio.ctl->state, gAudio.ctl->state | ShengAudioOutputReady, __ATOMIC_RELEASE);
    if (published) __atomic_store_n(&gAudio.serving, 1u, __ATOMIC_RELEASE); else native_audio_service[0] = -58;
    if (published && &native_audio_trace) native_audio_trace[21] = (uint32_t)nowMs();   // NM-R50 c26: when the service went live
    native_audio_stats[15] = (int32_t)(nowMs() - start);
    if (published) stage(60);
    for (;;) {
        const uint32_t ms = __atomic_exchange_n(&gToneReq, 0u, __ATOMIC_ACQ_REL);
        if (ms) {gAudio.toneMs = ms; playTone(); if (published) stage(60);}
        const uint32_t req = __atomic_exchange_n(&gReq, 0u, __ATOMIC_ACQ_REL);
        if (req) runRequest(req);
        serveStep(true);
    }
}

// The audio thread starts itself this long after the DSP start; AUDIO start by hand before that wins and the automatic start is skipped.
// NM-R50 c26: 45 s -> 1 s. audiomxd looks the service up once, in the plug-in's Initialize, well before 45 s (c25: one ShengAudio lookup,
// kIOReturnNotFound) and never again; the thread waits for the DSP channel itself (waitUp), so the service must be live by then.
volatile uint32_t gStarted;
constexpr uint32_t kAutoStartMs = 1000;
void autoStartThread(void *, wait_result_t) {
    IOSleep(kAutoStartMs);
    if (__atomic_exchange_n(&gStarted, 1u, __ATOMIC_ACQ_REL)) return;
    audioThread(nullptr, 0);
}
}  // namespace

extern "C" bool pdx_esim_vote_ldob15() {
    return native_mic_stats[2] == 3 || micRail();
}

// The plug-in's record of unanswered properties (ShengAudioDiag in the control page), for the log.
extern "C" const ShengAudioDiag *sheng_audio_diag(void) {
    return gAudio.ctl ? reinterpret_cast<const ShengAudioDiag *>(reinterpret_cast<const uint8_t *>(gAudio.ctl) + SHENG_AUDIO_DIAG_OFFSET) : nullptr;
}

extern "C" IOBufferMemoryDescriptor *sheng_audio_memory(uint32_t type) {
    if (!__atomic_load_n(&gAudio.serving, __ATOMIC_ACQUIRE)) return nullptr;
    IOBufferMemoryDescriptor *m = type == ShengAudioMemoryControl ? gAudio.control.get() : type == ShengAudioMemoryOutput ? gAudio.outRing.get() :
                                  type == ShengAudioMemoryInput ? gAudio.inRing.get() : nullptr;
    if (m) m->retain();
    return m;
}

// [audio-requests]: the plug-in's last 16 requests, each ms since boot << 4 | selector, oldest first from [16] (the next slot).
extern "C" {volatile uint64_t native_audio_requests[17];}
extern "C" volatile uint32_t pdx_rt_clamped;   // thread_policy.c (build patch): real-time requests over 50 ms taken as 50 ms
extern "C" int sheng_audio_request(uint32_t selector) {
    if (!__atomic_load_n(&gAudio.serving, __ATOMIC_ACQUIRE)) return -1;
    const uint64_t slot = __atomic_fetch_add(&native_audio_requests[16], 1, __ATOMIC_RELAXED) % 16;
    native_audio_requests[slot] = nowMs() << 4 | (selector & 15);
    switch (selector) {
    case ShengAudioStartOutput: __atomic_or_fetch(&gAudio.want, ShengAudioOutputRunning, __ATOMIC_ACQ_REL); break;
    case ShengAudioStopOutput: __atomic_and_fetch(&gAudio.want, ~ShengAudioOutputRunning, __ATOMIC_ACQ_REL); break;
    case ShengAudioStartInput: __atomic_or_fetch(&gAudio.want, ShengAudioInputRunning, __ATOMIC_ACQ_REL); break;
    case ShengAudioStopInput: __atomic_and_fetch(&gAudio.want, ~ShengAudioInputRunning, __ATOMIC_ACQ_REL); break;
    default: return -1;
    }
    wakeRequests();
    return 0;
}

extern "C" int sheng_audio_set_route(uint32_t route) {
    if (!__atomic_load_n(&gAudio.serving, __ATOMIC_ACQUIRE) || route > ShengAudioRouteReceiver) return -1;
    __atomic_store_n(&gAudio.wantRoute, route, __ATOMIC_RELEASE);
    wakeRequests();
    return 0;
}

extern "C" int sheng_audio_set_voice_mode(uint32_t mode) {
    if (!__atomic_load_n(&gAudio.serving, __ATOMIC_ACQUIRE) || mode > 1u) return -1;
    __atomic_store_n(&gAudio.wantVoiceMode, mode, __ATOMIC_RELEASE);
    wakeRequests();
    return 0;
}

// PDX234: called once right after the DSP start (PdxPowerControl startAll, next to the battery client). It only registers the channel:
// the DSP opens "adsp_apps" as soon as its audio services run, and GLINK drops an open for a name nobody registered.
extern "C" void pdx_audio_attach(void) {
    static volatile uint32_t once;
    if (__atomic_exchange_n(&once, 1u, __ATOMIC_ACQ_REL)) return;
    if (!sheng_adsp_channel || !sheng_adsp_send) {fail(1); return;}
    gAudio.ringLock = IOSimpleLockAlloc();
    if (!gAudio.ringLock) {fail(2); return;}
    gAudio.atten = 30;
    static const ShengAdspClient client = {dspState, dspReceive};
    gAudio.channel = sheng_adsp_channel("adsp_apps", kIntentSize, kIntentCount, 0, &client, nullptr);
    if (!gAudio.channel) {fail(5); return;}
    stage(5);
    thread_t thread = nullptr;
    if (kernel_thread_start(autoStartThread, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
}

// USB AUDIO [start | tone [ms] | i2s <interface> <line> | atten <dB>]; always answers with the state.
extern "C" {extern volatile int32_t native_adsp_audio[8] __attribute__((weak_import));}
static unsigned readNumber(const char *&s) {
    while (*s == ' ') ++s;
    unsigned v = 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + (unsigned)(*s++ - '0');
    return v;
}
static const char *findWord(const char *s, const char *w) {   // no strstr in this kernel
    const size_t n = strlen(w);
    for (; *s; ++s) if (!strncmp(s, w, n)) return s;
    return nullptr;
}
static uint64_t readHex(const char *&s) {
    while (*s == ' ') ++s;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    uint64_t v = 0;
    for (;; ++s) {
        const char c = *s;
        const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (d < 0) return v;
        v = v << 4 | (uint64_t)d;
    }
}
// NM-R50 c2, read-only: the apps SMMU state of the three audio streams (no register is written).
static unsigned smmuReport(char *out, unsigned size) {
    if (!gAudio.smmu.va && !mapRegion(kSmmu, TB_APPS_SMMU_SIZE, gAudio.smmu)) return (unsigned)snprintf(out, size, "AUDIO smmu map failed\n");
    struct smmu_io io = {reinterpret_cast<void *>(gAudio.smmu.va), smmuRd, smmuWr};
    AppsSmmuLock guard;
    if (!guard.ready()) return (unsigned)snprintf(out, size, "AUDIO smmu lock failed\n");
    const uint32_t idr0 = smmuRd(io.ctx, 0x20), idr1 = smmuRd(io.ctx, 0x24), idr2 = smmuRd(io.ctx, 0x28), cr0 = smmuRd(io.ctx, 0);
    const unsigned count = (idr0 & 255) > 128 ? 128 : (idr0 & 255), banks = idr1 & 255, pages = 1u << (((idr1 >> 28) & 7) + 1);
    int n = snprintf(out, size, "AUDIO smmu cr0=%x idr0=%x idr1=%x idr2=%x groups=%u banks=%u pages=%u\n", cr0, idr0, idr1, idr2, count, banks, pages);
    for (unsigned k = 0; k < sizeof kStreams / sizeof *kStreams; ++k) {
        const uint16_t stream = kStreams[k];
        unsigned hits = 0;
        for (unsigned i = 0; i < count && n > 0 && (unsigned)n < size; ++i) {
            const uint32_t smr = smmuRd(io.ctx, 0x800 + 4 * i);
            if (!(smr & 0x80000000u)) continue;
            const uint32_t mask = (smr >> 16) & 0x7fff;
            if (((smr ^ stream) & 0xffff & ~mask) != 0) continue;
            const uint32_t s2cr = smmuRd(io.ctx, 0xc00 + 4 * i), cbi = s2cr & 255;
            uint32_t sctlr = 0xffffffffu, cbar = 0xffffffffu;
            if (((s2cr >> 16) & 3) == 0 && cbi < banks && (pages + cbi) * 4096u < TB_APPS_SMMU_SIZE) {
                sctlr = smmuRd(io.ctx, (pages + cbi) * 4096u);
                cbar = smmuRd(io.ctx, 0x1000 + 4 * cbi);
            }
            n += snprintf(out + n, size - n, "sid %x slot=%u smr=%x s2cr=%x cb=%u sctlr=%x cbar=%x\n", stream, i, smr, s2cr, cbi, sctlr, cbar);
            ++hits;
        }
        if (!hits && n > 0 && (unsigned)n < size) n += snprintf(out + n, size - n, "sid %x unmapped\n", stream);
        if (n > 0 && (unsigned)n < size) {
            const struct smmu_plan p = smmu_plan_bypass(&io, stream, bufferPa(), kBufferBytes);
            n += snprintf(out + n, size - n, "  plan slot=%d bank=%u reuse=%d ready=%d err=%s\n", (int)p.slot, p.bank, p.reuse, p.bank_ready, p.error ? p.error : "-");
        }
    }
    return n < 0 ? 0 : (unsigned)n < size ? (unsigned)n : size - 1;
}
// NM-R50 c4: AUDIO probe [hold_ms]: pin levels, an optional slower reset pulse, then one DEVID read (register 0) per address.
// Only after the audio thread stopped with the bus up (st < 0, gBusReady).
static unsigned i2cProbe(const char *s, char *out, unsigned size) {
    if (!gBusReady || native_audio_stats[0] >= 0)
        return (unsigned)snprintf(out, size, "AUDIO probe needs a stopped thread with the bus up (st=%d bus=%u)\n", native_audio_stats[0], gBusReady);
    const unsigned hold = readNumber(s);
    int n = snprintf(out, size, "AUDIO probe hold=%u amperr=%08x/%08x\n", hold, gAmpErr[0], gAmpErr[1]);
    static const unsigned pins[] = {68, 69, 182, 183};
    Region r[4];
    for (unsigned i = 0; i < 4 && n > 0 && (unsigned)n < size; ++i) {
        if (!mapRegion(kTlmm + tb_tlmm_ctl(pins[i]), 0x1000, r[i])) {n += snprintf(out + n, size - n, "gpio%u map failed\n", pins[i]); continue;}
        n += snprintf(out + n, size - n, "gpio%u cfg=%x io=%x\n", pins[i], rd32(r[i].va, 0), rd32(r[i].va, 4));
    }
    if (hold && r[3].va) {
        wr32(r[3].va, 4, 0); wr32(r[3].va, 0, 1u << 9 | 1u << 12);
        IOSleep(hold > 200 ? 200 : hold);
        wr32(r[3].va, 4, 1u << 1);
        IOSleep(20);
        if (n > 0 && (unsigned)n < size)
            n += snprintf(out + n, size - n, "reset pulsed, gpio183 io=%x gpio182 io=%x\n", rd32(r[3].va, 4), r[2].va ? rd32(r[2].va, 4) : 0);
    }
    static const uint8_t addrs[] = {0x30, 0x31, 0x32, 0x33, 0x40, 0x41};
    for (unsigned i = 0; i < sizeof addrs && n > 0 && (unsigned)n < size; ++i) {
        Cs35Action a = {};
        a.length = 4; a.read_length = 4;   // register 0 (DEVID): 32-bit address, 32-bit value
        uint32_t v = 0;
        gI2cLast = 0;
        const bool ok = transfer(0, addrs[i], a, &v);
        n += snprintf(out + n, size - n, "@%02x %s %08x\n", addrs[i], ok ? "ok" : "fail", ok ? v : gI2cLast);
    }
    return n < 0 ? 0 : (unsigned)n < size ? (unsigned)n : size - 1;
}
// NM-R50 c7: AUDIO pin <gpio 126-129> [func]: optionally set the pad's function (drive and pull kept), then sample its input level
// 20000 times: a pad carrying the 1.536 MHz bit clock shows both levels and many changes, an idle one none.
static unsigned pinSample(const char *s, char *out, unsigned size) {
    const unsigned gpio = readNumber(s);
    while (*s == ' ') ++s;
    const bool setFunc = *s >= '0' && *s <= '9';
    const unsigned func = setFunc ? readNumber(s) : 0;
    if (gpio > 209 || func > 15 || (setFunc && (gpio < 126 || gpio > 129))) return (unsigned)snprintf(out, size, "AUDIO pin rc=-22\n");
    Region r;
    if (!mapRegion(kTlmm + tb_tlmm_ctl(gpio), 0x1000, r)) return (unsigned)snprintf(out, size, "AUDIO pin map failed\n");
    const uint32_t before = rd32(r.va, 0);
    if (setFunc) wr32(r.va, 0, (before & ~(0xfu << 2)) | func << 2);
    const uint64_t t0 = mach_absolute_time();
    uint32_t ones = 0, changes = 0, last = rd32(r.va, 4) & 1u;
    for (unsigned i = 0; i < 20000; ++i) {
        const uint32_t v = rd32(r.va, 4) & 1u;
        ones += v; changes += v != last; last = v;
    }
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time() - t0, &ns);
    return (unsigned)snprintf(out, size, "AUDIO pin gpio%u cfg=%x->%x ones=%u changes=%u ns=%llu st=%d\n", gpio, before, rd32(r.va, 0), ones, changes,
                              (unsigned long long)ns, native_audio_stats[0]);
}
// NM-R50 c8: AUDIO rd <amp 0|1> <hex reg>: one amplifier register; AUDIO pll <hex code>: the PLL reference sequence again on both
// amplifiers, live (cs35l45_set_pll order), then EINT_3 after 20 ms (bit 1 PLL lock, bit 4 unlock). Only with the bus up.
static unsigned ampRead(const char *s, char *out, unsigned size) {
    const unsigned amp = readNumber(s);
    const uint32_t reg = (uint32_t)readHex(s);
    if (!gBusReady || amp > 1) return (unsigned)snprintf(out, size, "AUDIO rd rc=-22 bus=%u\n", gBusReady);
    Cs35Step st[1] = {{Cs35Read, reg, 0, 0}};
    Cs35Run run;
    gI2cLast = 0;
    const bool ok = runProgram(amp, st, 1, run);
    return (unsigned)snprintf(out, size, "AUDIO rd amp%u %05x = %08x %s\n", amp, reg, ok ? run.reads[0] : gI2cLast, ok ? "ok" : "fail");
}
static unsigned ampPll(const char *s, char *out, unsigned size) {
    const uint32_t code = (uint32_t)readHex(s);
    if (!gBusReady || code > 0x3f) return (unsigned)snprintf(out, size, "AUDIO pll rc=-22 bus=%u\n", gBusReady);
    int n = snprintf(out, size, "AUDIO pll code=%x\n", code);
    for (unsigned amp = 0; amp < 2 && n > 0 && (unsigned)n < size; ++amp) {
        const Cs35Step st[] = {
            {Cs35Write, CS35_IRQ1_EINT_3, 0, 0xffffffffu},
            {Cs35Update, CS35_REFCLK_INPUT, 0x800u, 0x800u},
            {Cs35Update, CS35_REFCLK_INPUT, 0x7e0u, code << 5},
            {Cs35Update, CS35_REFCLK_INPUT, 0x10u, 0u},
            {Cs35Update, CS35_REFCLK_INPUT, 0x800u, 0u},
            {Cs35Update, CS35_REFCLK_INPUT, 0x10u, 0x10u},
            {Cs35DelayMs, 0, 0, 20},
            {Cs35Read, CS35_REFCLK_INPUT, 0, 0},
            {Cs35Read, CS35_IRQ1_EINT_3, 0, 0},
            {Cs35Read, 0x0000E098u, 0, 0},       // IRQ1_STS_3
        };
        Cs35Run run;
        gI2cLast = 0;
        const bool ok = runProgram(amp, st, sizeof st / sizeof *st, run);
        n += snprintf(out + n, size - n, "amp%u %s refclk=%x eint3=%x sts3=%x err=%x\n", amp, ok ? "ok" : "fail", run.reads[0], run.reads[1], run.reads[2], gI2cLast);
    }
    return n < 0 ? 0 : (unsigned)n < size ? (unsigned)n : size - 1;
}
// NM-R50 c9: AUDIO lpi <pin 0-22> [func]: the LPASS LPI TLMM pad (0x6E80000 + pin * 0x1000: cfg, value bit 0 in) like AUDIO pin.
// Only with the audio path up (the DSP holds the LPASS votes; AUDIO vote 1/2 adds them).
static unsigned lpiSample(const char *s, char *out, unsigned size) {
    const unsigned pin = readNumber(s);
    while (*s == ' ') ++s;
    const bool setFunc = *s >= '0' && *s <= '9';
    const unsigned func = setFunc ? readNumber(s) : 0;
    if (pin > 22 || func > 4 || native_audio_stats[0] < 56) return (unsigned)snprintf(out, size, "AUDIO lpi rc=-22\n");
    Region r;
    if (!mapRegion(0x06e80000ULL + pin * 0x1000ULL, 0x1000, r)) return (unsigned)snprintf(out, size, "AUDIO lpi map failed\n");
    const uint32_t before = rd32(r.va, 0);
    if (setFunc) wr32(r.va, 0, (before & ~(0xfu << 2)) | func << 2);
    uint32_t ones = 0, changes = 0, last = rd32(r.va, 4) & 1u;
    for (unsigned i = 0; i < 20000; ++i) {
        const uint32_t v = rd32(r.va, 4) & 1u;
        ones += v; changes += v != last; last = v;
    }
    return (unsigned)snprintf(out, size, "AUDIO lpi %u cfg=%x->%x ones=%u changes=%u\n", pin, before, rd32(r.va, 0), ones, changes);
}
// NM-R71 c1: the microphone: bring-up stage/PRM/rail/SoundWire version/link/devices/id/efuse, the boot capture test (stage, status,
// asked, back, bytes, peak, mean, non-zero), ready/capturing, capture frames, and the capture peak (native_audio_service[7] high half).
int micReport(char *out, unsigned size) {
    const ShengAudioControl *c = gAudio.ctl;
    return snprintf(out, size, "mic st=%d prm=%x rail=%d swr=%x link=%x devs=%x id=%x/%x efuse=%x chip=%x to=%d ms=%d cap st=%d status=%d asked=%d back=%d bytes=%d peak=%d mean=%d nz=%d ready=%d capturing=%d in=%llu cappeak=%u\n",
        native_mic_stats[0], (unsigned)native_mic_stats[1], native_mic_stats[2], (unsigned)native_mic_stats[3], (unsigned)native_mic_stats[4],
        (unsigned)native_mic_stats[5], (unsigned)native_mic_stats[7], (unsigned)native_mic_stats[6], (unsigned)native_mic_stats[8], (unsigned)native_mic_stats[9],
        native_mic_stats[14], native_mic_stats[15], native_mic_capture[0], native_mic_capture[1], native_mic_capture[2], native_mic_capture[3],
        native_mic_capture[4], native_mic_capture[5], native_mic_capture[6], native_mic_capture[7], gAudio.micReady ? 1 : 0, gAudio.capturing ? 1 : 0,
        c ? (unsigned long long)c->in_frames : 0ull, ((unsigned)native_audio_service[7] >> 16) & 0xffffu);
}
// NM-R71 c3: decimator 0's input (0 AMIC3, 1-4 DMIC0-3), the scan's per-input peak / mean / non-zero, micbias 1, the DMIC clock and pad
// registers.
int dmicReport(char *out, unsigned size) {
    const volatile int32_t *d = native_mic_dmic;
    return snprintf(out, size, "dmic sel=%d pk=%d/%d/%d/%d/%d mean=%d/%d/%d/%d/%d nz=%d/%d/%d/%d/%d mb1=%d va84=%x va88=%x va94=%x lpi6-9=%x/%x/%x/%x gain=%d tx40c=%x\n",
        d[16], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15],
        (unsigned)d[17], (unsigned)d[18], (unsigned)d[19], (unsigned)d[20], (unsigned)d[21], (unsigned)d[22], (unsigned)d[23], (int)gMicGain, gMicTx ? rd32(gMicTx, 0x40c) : 0xffffffffu);
}

int c131Report(char *out, unsigned size) {
    const ShengAudioControl *c = gAudio.ctl;
    const ShengAudioDiag *dg = sheng_audio_diag();
    const uint32_t route = c ? c->route : 0u;
    const uint32_t lead_ms = c ? (c->lead_frames + 24u) / 48u : 0u;
    const uint32_t vlead_ms = c ? (c->voice_lead_frames + 24u) / 48u : 0u;
    const int32_t base_lead_ms = native_audio_sync[4] / 48;
    const uint32_t cap_lag_ms = c ? (c->in_lag_frames + 24u) / 48u : 0u;
    const uint32_t rtt_ms = c ? (c->rtt_frames + 24u) / 48u : 0u;
    const uint32_t out_pk = (uint32_t)native_audio_service[7] & 0xffffu;
    const uint32_t in_pk = ((uint32_t)native_audio_service[7] >> 16) & 0xffffu;
    return snprintf(out, size,
        "c131 route=%s vmode=%u inflight=%u lead_ms=%u vlead_ms=%u base_lead_ms=%d cap_lag_ms=%u rtt_ms=%u "
        "underrun=%u out_late=%u in_misses=%u holes=%u switches=%u pll_restarts=%u "
        "amp0_qdb=%d amp1_qdb=%d r7000=%08x/%08x gain=%u/%u out_peak=%u in_peak=%u "
        "ahead=%d/%d behind=%d/%d rcv_vol=%u spk_w=%u rcv_w=%u\n",
        route == ShengAudioRouteReceiver ? "rcv" : "spk",
        c ? c->voice_mode : 0u,
        c ? c->active_inflight : 0u,
        lead_ms, vlead_ms, base_lead_ms, cap_lag_ms, rtt_ms,
        c ? c->out_underruns : 0u,
        c ? c->out_late : 0u,
        dg ? dg->in_misses : 0u,
        c ? c->out_holes : 0u,
        c ? c->route_switches : 0u,
        c ? c->pll_restarts : 0u,
        c ? (int)c->amp_vol_qdb[0] : 0,
        c ? (int)c->amp_vol_qdb[1] : 0,
        c ? c->amp_reg7000[0] : 0u,
        c ? c->amp_reg7000[1] : 0u,
        c ? c->amp_gain_code[0] : 0u,
        c ? c->amp_gain_code[1] : 0u,
        out_pk, in_pk,
        dg ? (int)dg->ahead_min : 0, dg ? (int)dg->ahead_max : 0,
        dg ? (int)dg->behind_min : 0, dg ? (int)dg->behind_max : 0,
        dg ? dg->rcv_volume_milli : 0u,
        dg ? dg->spk_writes : 0u,
        dg ? dg->rcv_writes : 0u);
}

extern "C" unsigned pdx_audio_ctl(const char *arg, char *out, unsigned size) {
    volatile uint32_t &started = gStarted;
    int rc = 0;
    while (*arg == ' ') ++arg;
#if PDX_DEV_DIAG
    if (!strncmp(arg, "probe", 5)) return i2cProbe(arg + 5, out, size);
    if (!strncmp(arg, "pin", 3)) return pinSample(arg + 3, out, size);
    if (!strncmp(arg, "lpi", 3)) return lpiSample(arg + 3, out, size);
    if (!strncmp(arg, "vote", 4) || !strncmp(arg, "recfg", 5)) {
        const bool vote = arg[0] == 'v';
        const char *s = arg + (vote ? 4 : 5);
        const unsigned a = vote ? readNumber(s) : 0;
        if (native_audio_stats[0] < 56 || (vote && (a < 1 || a > 3))) return (unsigned)snprintf(out, size, "AUDIO req rc=-22\n");
        const uint32_t seq = gReqSeq;
        __atomic_store_n(&gReq, (vote ? 1u : 2u) << 24 | a, __ATOMIC_RELEASE);
        for (unsigned i = 0; i < 300 && gReqSeq == seq; ++i) IOSleep(10);
        return (unsigned)snprintf(out, size, "AUDIO req %s stat=%08x clk=%x lpaif=%u intf=%u sd=%u\n", vote ? "vote" : "recfg", gReqStat, gI2sClockId,
                                  pdx_ar_lpaif, pdx_ar_i2s_intf, pdx_ar_i2s_sd);
    }
    if (!strncmp(arg, "order", 5)) {
        const char *s = arg + 5;
        gAmpFirst = readNumber(s) ? 1u : 0u;
        const unsigned d = readNumber(s);
        if (d && d <= 200) gAmpDelayMs = d;
        return (unsigned)snprintf(out, size, "AUDIO order after=%u delay=%u\n", gAmpFirst, gAmpDelayMs);
    }
    if (!strncmp(arg, "wr", 2)) {
        const char *s = arg + 2;
        const unsigned amp = readNumber(s);
        const uint32_t reg = (uint32_t)readHex(s), val = (uint32_t)readHex(s);
        if (!gBusReady || amp > 1) return (unsigned)snprintf(out, size, "AUDIO wr rc=-22\n");
        if (reg == CS35_AMP_PCM_CONTROL && (val == 0u || (val & CS35_PCM_CTRL_KEEP_BIT) == 0u))
            return (unsigned)snprintf(out, size, "AUDIO wr rc=-22 guard_0x7000_bit20\n");
        Cs35Step st[2] = {{Cs35Write, reg, 0, val}, {Cs35Read, reg, 0, 0}};
        Cs35Run run;
        gI2cLast = 0;
        const bool ok = runProgram(amp, st, 2, run);
        return (unsigned)snprintf(out, size, "AUDIO wr amp%u %05x <- %08x read %08x %s\n", amp, reg, val, run.reads[0], ok ? "ok" : "fail");
    }
    if (!strncmp(arg, "rd", 2)) return ampRead(arg + 2, out, size);
    if (!strncmp(arg, "pll", 3)) return ampPll(arg + 3, out, size);
    if (!strncmp(arg, "smmu", 4)) return smmuReport(out, size);
#endif
    if (!strncmp(arg, "micgain", 7)) {   // NM-R71 c7: AUDIO micgain <-84..40>: decimator 0's digital gain in dB, live
        const char *q = arg + 7;
        while (*q == ' ') ++q;
        const bool neg = *q == '-';
        if (neg || *q == '+') ++q;
        int v = 0, digits = 0;
        while (*q >= '0' && *q <= '9' && digits < 3) { v = v * 10 + (*q++ - '0'); ++digits; }
        if (neg) v = -v;
        if (!digits || v < -84 || v > 40 || !gMicTx) return (unsigned)snprintf(out, size, "AUDIO micgain rc=-22\n");
        gMicGain = v;
        wr32(gMicTx, 0x40c, (uint32_t)v & 0xffu);
        const int n = snprintf(out, size, "AUDIO micgain %d tx40c=%x\n", v, rd32(gMicTx, 0x40c));
        return n + (unsigned)dmicReport(out + n, size - n);
    }
    if (!strncmp(arg, "micsel", 6)) {   // NM-R71 c3: AUDIO micsel <0-4>: decimator 0's input, live (0 AMIC3, 1-4 DMIC0-3)
        const char *q = arg + 6;
        while (*q == ' ') ++q;
        if (*q < '0' || *q > '4' || !gMicTx) return (unsigned)snprintf(out, size, "AUDIO micsel rc=-22\n");
        gMicSel = (uint32_t)(*q - '0');
        micInput(gMicTx, gMicSel);
        const int n = snprintf(out, size, "AUDIO micsel %u tx100=%x tx104=%x tx404=%x\n", gMicSel, rd32(gMicTx, 0x100), rd32(gMicTx, 0x104), rd32(gMicTx, 0x404));
        return n + (unsigned)dmicReport(out + n, size - n);
    }
    if (!strncmp(arg, "mic", 3)) {   // NM-R71 c1: AUDIO mic: bring the microphone up (or run its 2 s capture test again), then report
        if (native_audio_stats[0] < 56) return (unsigned)snprintf(out, size, "AUDIO mic rc=-22\n");
        const bool scan = !strncmp(arg + 3, "scan", 4);   // NM-R71 c3: AUDIO micscan: the 5-input capture scan again (not while capturing)
        const uint32_t seq = gReqSeq;
        __atomic_store_n(&gReq, 3u << 24 | (scan ? 1u : 0u), __ATOMIC_RELEASE);
        for (unsigned i = 0; i < 1000 && gReqSeq == seq; ++i) IOSleep(10);
        int n = snprintf(out, size, "AUDIO mic stat=%08x\n", gReqStat);
        n += micReport(out + n, size - n);
        return n + (unsigned)dmicReport(out + n, size - n);
    }
    if (!strncmp(arg, "c131", 4)) {      // NM-R72 c131 (read-only): concise Pack C-3 telemetry
        const int n = c131Report(out, size);
        return n < 0 ? 0 : (unsigned)n < size ? (unsigned)n : size - 1;
    }
    if (!strncmp(arg, "peakclr", 7)) {   // NM-R70 c1: zero the plug-in's pre-volume peak and the service's post-volume peak
        const ShengAudioDiag *dg = sheng_audio_diag();
        if (dg) const_cast<ShengAudioDiag *>(dg)->mix_peak = 0;
        native_audio_service[7] = 0;
        return (unsigned)snprintf(out, size, "AUDIO peakclr ok=%d\n", dg ? 1 : 0);
    }
#if PDX_DEV_DIAG
    if (!strncmp(arg, "props", 5)) {
        // NM-R50 c28: AUDIO props [start] (read-only): the plug-in's unanswered properties (diag selector/where) and every distinct property
        // access in order (trace: selector, object << 24 | scope's first byte << 16 | 1 set | 2 failed), from the shared control page.
        const char *s = arg + 5;
        const unsigned from = readNumber(s);
        if (!gAudio.ctl) return (unsigned)snprintf(out, size, "AUDIO props rc=-19\n");
        const uint8_t *base = reinterpret_cast<const uint8_t *>(gAudio.ctl);
        const ShengAudioDiag *dg = reinterpret_cast<const ShengAudioDiag *>(base + SHENG_AUDIO_DIAG_OFFSET);
        const ShengAudioTrace *tr = reinterpret_cast<const ShengAudioTrace *>(base + SHENG_AUDIO_TRACE_OFFSET);
        auto cc = [](uint32_t v, char *c) {
            for (int i = 0; i < 4; ++i) {const char ch = (char)(v >> (24 - 8 * i)); c[i] = ch >= 32 && ch < 127 ? ch : '.';}
            c[4] = 0;
        };
        char c[5];
        const unsigned dn = dg->count < SHENG_AUDIO_DIAG_SLOTS ? dg->count : SHENG_AUDIO_DIAG_SLOTS;
        const unsigned tn = tr->count < SHENG_AUDIO_TRACE_SLOTS ? tr->count : SHENG_AUDIO_TRACE_SLOTS;
        int n = snprintf(out, size, "AUDIO props unanswered=%u trace=%u from=%u\n", dg->count, tr->count, from);
        if (!from)
            for (unsigned i = 0; i < dn && n > 0 && (unsigned)n + 40 < size; ++i) {
                cc(dg->selector[i], c);
                n += snprintf(out + n, size - n, "u %s obj=%u scope=%02x\n", c, dg->where[i] >> 24, dg->where[i] & 0xffu);
            }
        unsigned i = from;
        for (; i < tn && n > 0 && (unsigned)n + 48 < size; ++i) {
            cc(tr->entry[i][0], c);
            const uint32_t info = tr->entry[i][1];
            n += snprintf(out + n, size - n, "t%u %s obj=%u sc=%c %s%s\n", i, c, info >> 24, (char)((info >> 16) & 0xff) >= 32 ? (char)((info >> 16) & 0xff) : '.',
                          (info & 1) ? "set" : "get", (info & 2) ? " FAIL" : "");
        }
        if (n > 0 && (unsigned)n < size) n += snprintf(out + n, size - n, "next=%u\n", i);
        return n > 0 ? (unsigned)n : 0u;
    }
#endif
    if (!strncmp(arg, "idle", 4)) {
        const char *q = arg+4;
        while (*q == ' ') ++q;
        if (*q) {
            if ((*q != '0' && *q != '1') || q[1]) return (unsigned)snprintf(out,size,"ERR idle\n");
            __atomic_store_n(&gAudio.noPark,(unsigned)(*q=='0'),__ATOMIC_RELEASE);
            if (__atomic_load_n(&gAudio.serving,__ATOMIC_ACQUIRE)) wakeRequests();
        }
        return (unsigned)snprintf(out,size,"idle enabled=%u park=%u resume=%u epoch=%u\n",
            !__atomic_load_n(&gAudio.noPark,__ATOMIC_ACQUIRE),__atomic_load_n(&gAudio.parks,__ATOMIC_RELAXED),
            __atomic_load_n(&gAudio.resumes,__ATOMIC_RELAXED),gAudio.wake.snapshot());
    }
#if PDX_DEV_DIAG
    if (!strncmp(arg, "scan", 4)) {   // AUDIO scan [hexpa]: read-only, default the buffer address
        const char *s = arg + 4;
        uint64_t pa = readHex(s);
        if (!pa) pa = bufferPa();
        Region r = {};
        uint32_t sum = 0, nz = 0;
        const bool ok = (pa == gAudio.bufferPa && gAudio.low.va) ? scanLow(pa, gAudio.low, sum, nz) : scanLow(pa, r, sum, nz);
        return (unsigned)snprintf(out, size, "AUDIO scan pa=%llx ok=%d xor=%08x nonzero=%u/%u\n", (unsigned long long)pa, ok, sum, nz, kBufferBytes / 4);
    }
    if (!strncmp(arg, "clk", 3)) {
        const char *s = arg + 3;
        const uint64_t id = readHex(s);
        if (started) rc = -16;
        else if (!id || id > 0xffff) rc = -22;
        else gI2sClockId = (uint32_t)id;
    } else if (!strncmp(arg, "pa", 2)) {
        const char *s = arg + 2;
        const uint64_t pa = readHex(s);
        if (started) rc = -16;
        else if (!pa || (pa & 0xfff) || pa + kBufferBytes > 0x100000000ULL) rc = -22;
        else gPaOverride = pa;
    } else if (!strncmp(arg, "start", 5)) {
        // AUDIO start [nosmmu] [noclear] [upto <stage>]
        const char *s = arg + 5;
        gNoSmmu = findWord(s, "nosmmu") != nullptr;
        gNoClear = findWord(s, "noclear") != nullptr;
        if (const char *u = findWord(s, "upto")) {u += 4; gMaxStage = (int)readNumber(u);}
        if (!gAudio.channel) rc = -19;
        else if (__atomic_exchange_n(&started, 1u, __ATOMIC_ACQ_REL)) rc = -16;
        else {
            thread_t thread = nullptr;
            if (kernel_thread_start(audioThread, nullptr, &thread) != KERN_SUCCESS) rc = -12;
            else thread_deallocate(thread);
        }
    } else if (!strncmp(arg, "tone", 4)) {
#else
    if (!strncmp(arg, "tone", 4)) {
#endif
        const char *s = arg + 4;
        unsigned ms = readNumber(s);
        if (!ms) ms = 1500;
        if (ms > 10000) ms = 10000;
        if (native_audio_stats[0] < 56) rc = -11;
        else __atomic_store_n(&gToneReq, ms, __ATOMIC_RELEASE);
#if PDX_DEV_DIAG
    } else if (!strncmp(arg, "i2s", 3)) {
        const char *s = arg + 3;
        const unsigned intf = readNumber(s), line = readNumber(s);
        while (*s == ' ') ++s;
        const unsigned lpaif = *s >= '0' && *s <= '9' ? readNumber(s) : pdx_ar_lpaif;
        (void)started;                             // c9: AUDIO recfg sends them to the open device graph
        if (intf > 15 || line < 1 || line > 8 || lpaif > 15) rc = -22;
        else {pdx_ar_i2s_intf = intf; pdx_ar_i2s_sd = line; pdx_ar_lpaif = lpaif;}
    } else if (!strncmp(arg, "atten", 5)) {
        const char *s = arg + 5;
        const unsigned db = readNumber(s);
        if (db < 12 || db > 90) rc = -22;          // never louder than -12 dBFS from here
        else gAudio.atten = db;
#endif
    } else if (*arg) rc = -22;
    const volatile int32_t *a = native_audio_stats;
    int n = snprintf(out, size, "AUDIO rc=%d st=%d status=%d ans=%d map=%x sent=%d done=%d found=%x lock=%x err=%x smmu=%x bus=%x op=%x i2cfail=%d starts=%x up=%u ready_ms=%d\n"
        "i2s intf=%u line=%u atten=%u pa=%llx pre_xor=%08x pre_nonzero=%u sub=%d opt=%d%d upto=%d prm=%x lpi=%x\n",
        rc, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[12], a[13], a[14], gAudio.up, a[15],
        pdx_ar_i2s_intf, pdx_ar_i2s_sd, gAudio.atten, (unsigned long long)native_audio_pa, gPreSum, gPreNonzero, gSub, gNoSmmu, gNoClear, gMaxStage, gPrmI2s, gLpiCfg);
    for (unsigned amp = 0; amp < CS35_AMPS && n > 0 && (unsigned)n < size; ++amp)
        n += snprintf(out + n, size - n, "amp%u @%02x devid=%x rev=%x eint1=%x eint3=%x\n", amp, cs35_address(amp), native_audio_amps[amp][0],
            native_audio_amps[amp][1], native_audio_amps[amp][2], native_audio_amps[amp][3]);
    if (&native_adsp_audio && n > 0 && (unsigned)n < size)
        n += snprintf(out + n, size - n, "glink sent=%d deferred=%d refused=%d queued=%d asked=%d intents=%d largest=%d lastlen=%d\n",
            native_adsp_audio[0], native_adsp_audio[1], native_adsp_audio[2], native_adsp_audio[3], native_adsp_audio[4],
            native_adsp_audio[5], native_adsp_audio[6], native_adsp_audio[7]);
    // NM-R50 c14: the service and the plug-in. service: [0] state (1 published), opens, closes, requests, refused, memory maps; the host
    // clock request's steps; the plug-in's own record in the control page (loads, property accesses, host clock result, volume sets/value).
    if (n > 0 && (unsigned)n < size) {
        const ShengAudioDiag *dg = sheng_audio_diag();
        n += snprintf(out + n, size - n, "svc st=%d opens=%d closes=%d reqs=%d refused=%d maps=%d clk=%llx/%llx/%llx/%llx mount=%d/%d plug loads=%u props=%u hostclk=%u/%d vol=%u sets=%u io=%u writes=%u peak=%u/%u\n",
            native_audio_service[0], native_audio_service[1], native_audio_service[2], native_audio_service[3], native_audio_service[4], native_audio_service[5],
            (unsigned long long)native_audio_clock[0], (unsigned long long)native_audio_clock[1], (unsigned long long)native_audio_clock[2], (unsigned long long)native_audio_clock[3],
            native_gpu_addon4_stage, native_gpu_addon4_status, dg ? dg->loads : 0u, dg ? dg->count : 0u, dg ? dg->host_clock : 0u, dg ? (int)dg->host_clock_result : 0, dg ? dg->volume_milli : 0u, dg ? dg->volume_sets : 0u,
            dg ? dg->io_frames : 0u, dg ? dg->writes : 0u, dg ? dg->mix_peak : 0u, (unsigned)native_audio_service[7] & 0xffffu);  // NM-R70 c1: pre-/post-volume peak
    }
    if (n > 0 && (unsigned)n < size) n += c131Report(out + n, size - n);  // NM-R72 c131
    if (n > 0 && (unsigned)n < size) n += micReport(out + n, size - n);   // NM-R71 c1
    if (n > 0 && (unsigned)n < size) n += dmicReport(out + n, size - n);   // NM-R71 c3
    // NM-R50 c22: audiomxd's kobject calls that reached the sandbox verdict (count, last 8 as msgh_id/port type, + when granted), opens of the
    // service and the service grant's verdict, class grants, main-port grants.
    if (&native_audio_trace && n > 0 && (unsigned)n < size) {
        const volatile uint32_t *k = native_audio_trace;
        n += snprintf(out + n, size - n, "kobj n=%u open=%u/%u clsgrant=%u mainport=%u match=%u/%u ring=", k[0], k[10], k[11], k[13], k[14], k[12] & 0xffffu, k[12] >> 16);
        for (unsigned r = 0; r < 8 && n > 0 && (unsigned)n < size; ++r)
            n += snprintf(out + n, size - n, "%s%u%s/%u", r ? "," : "", (k[2 + r] >> 8) & 0x7fffffu, (k[2 + r] & 0x80000000u) ? "+" : "-", k[2 + r] & 0xffu);
        // NM-R50 c25: matching lookups by the audio server: all / naming ShengAudio / found / iterator lookups naming it, last kr.
        if (n > 0 && (unsigned)n < size)
            n += snprintf(out + n, size - n, " look=%u/%u/%u/%u kr=%x lookms=%u servems=%u wait=%u rtclamp=%u", k[15], k[16], k[17], k[18], k[19], k[20], k[21], k[22], pdx_rt_clamped);
        if (n > 0 && (unsigned)n < size) n += snprintf(out + n, size - n, "\n");
    }
    return n < 0 ? 0 : (unsigned)n < size ? (unsigned)n : size - 1;
}
