// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 NM-FP-F3a: Pure C/C++17 Fingerprint Bridge Core (Zero Heap, Zero Platform Deps)
// Shared 1:1 across XNU kernel (PdxFpUserClient.cpp, PdxFpF1Probe.cpp, NativeHidInput),
// arm64e userland dylibs (UniXNUFP.dylib, libBKDM1.dylib), and Clang 21 host tests.
//
// Security invariants enforced at ABI + logic layer:
//   - data_persist = 0 (RAM VFS only; dbUUID refreshes on reboot)
//   - Daily match strictly requires wc_delta == 0 (RPMB Type 1 forever denied; fail-closed)
//   - Zero raw image, template, HAT ("ATAT"), or GK handle fields in any ABI struct
//   - Power-key long press >= 1000 ms (force power-off / SOS) is NEVER suppressed
//   - ABI v2 strictly rejects v1 / mismatched-version requests

#ifndef PDX_FP_BRIDGE_CORE_H
#define PDX_FP_BRIDGE_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================================
// 1. Shared ABI Constants & Selectors (C / ObjC / C++17)
// ============================================================================

#define PDX_FP_SERVICE_NAME            "PdxFpService"
#define PDX_FP_USERCLIENT_NAME         "PdxFpUserClient"
#define PDX_FP_BRIDGE_MAGIC            0x50444633U  // "PDF3"
#define PDX_FP_BRIDGE_ABI_VERSION      2U           // P2-29: bumped v1 -> v2 (rejects stale v1)
#define PDX_FP_MAX_TEMPLATES           10U
#define PDX_FP_EVENT_RING_SIZE         32U
#define PDX_FP_EVENT_RING_MASK         (PDX_FP_EVENT_RING_SIZE - 1U)

// Exact bix_agent finger-off acceptance bitmask: {0, 1, 2, 4, 17}
// Mirrors pdx_fp_f2::kBixFingerOffImgMask (PdxFpF2Core.h:102)
#define PDX_FP_FINGER_OFF_IMG_MASK     0x00020017U

// Power-key bidirectional anti-conflict timing constants
#define PDX_FP_PWR_SUPPRESS_WINDOW_NS  800000000ULL  // 800 ms lockscreen unlock suppress window
#define PDX_FP_APP_JITTER_WINDOW_NS    300000000ULL  // 300 ms desktop app-match bounce window
#define PDX_FP_PWR_LONG_PRESS_MS       1000U         // >= 1000 ms force shutdown/SOS NEVER suppressed
#define PDX_FP_PWR_LONG_PRESS_NS       1000000000ULL // Exact nanosecond threshold for >=1000 ms hold

// Wait-lift polling timing bounds (P0-30 / P0-02)
#define PDX_FP_WAIT_LIFT_POLL_MS       20U
#define PDX_FP_WAIT_LIFT_TIMEOUT_NS    15000000000ULL // 15 s bounded wait-lift timeout

// Forbidden secret TLV tag ("ATAT" = 69 B HAT) for zero-leak verification
#define PDX_FP_FORBIDDEN_HAT_TAG       0x54415441U

// FpMatchStartReq.flags bits
#define PDX_FP_MATCH_FLAG_PRESENCE_ONLY (1U << 0)  // P1-26: presence-only WOT detect (no unlock)
#define PDX_FP_MATCH_FLAG_AUTO_REARM    (1U << 1)  // Auto re-arm after lift (background fdet / retries)
#define PDX_FP_MATCH_FLAG_VALID_MASK    0x03U

// FpEvent.evtFlags bits (non-PII routing/ownership/flow-control hints)
#define PDX_FP_EVT_FLAG_BKDM_ACTIVE    (1U << 0)  // Snapshot at event creation: biometrickitd connected
#define PDX_FP_EVT_FLAG_UNLOCK_ALLOWED (1U << 1)  // Match decision authorized unlock
#define PDX_FP_EVT_FLAG_WAKE_DISPLAY   (1U << 2)  // Match occurred while sleeping; wake triggered
#define PDX_FP_EVT_FLAG_RING_DROPPED   (1U << 3)  // Client cursor fell behind 32-slot ring -> resync!
#define PDX_FP_EVT_FLAG_MORE_PENDING   (1U << 4)  // More unread events remain in ring for this client
#define PDX_FP_EVT_FLAG_PRESENCE_ONLY  (1U << 5)  // Event originated from presence-only WOT session

// IOExternalMethodDispatch selectors (0..7 only; >= 8 strictly unsupported)
enum PdxFpSelector {
    kFpSelGetState      = 0,
    kFpSelListTemplates = 1,
    kFpSelStartMatch    = 2,
    kFpSelStop          = 3,
    kFpSelEnrollStart   = 4,
    kFpSelDelete        = 5,
    kFpSelPollEvent     = 6,
    kFpSelQueryPwrGuard = 7,
    kFpSelUiTrace       = 8,
    kFpSelCount         = 9
};

// Event types (state enum + fid only; ZERO biometric payload)
enum PdxFpEventType {
    kFpEvtNone           = 0,
    kFpEvtWotTouch       = 1,
    kFpEvtMatch          = 2,
    kFpEvtNoMatch        = 3,
    kFpEvtFingerOff      = 4,
    kFpEvtEnrollProgress = 5,
    kFpEvtEnrollComplete = 6,
    kFpEvtError          = 7
};

// Event source phase (P0-30: strictly separates capture-phase img=0 from independent wait-lift!)
enum PdxFpEventPhase {
    kFpPhaseNone     = 0,
    kFpPhaseCapture  = 1, // 0x0011(1)/(3) or 0x0021(1)/(3) capture/process/match
    kFpPhaseWaitLift = 2, // Independent 0x0011(2) / 0x0021(2) finger-off check ONLY
    kFpPhaseArm      = 3, // 0x0011(1) / 0x0021(1) WOT arming
    kFpPhaseCommit   = 4  // 0x0011(6) template commit
};

// Hardware listen state returned in FpRcRsp & FpStateOut (P0-23)
enum PdxFpListenState {
    kFpListenIdle            = 0, // Session stopped / idle
    kFpListenWotArmed        = 1, // Hardware WOT IRQ (0x8004(0) + GPIO40 LEVEL_HIGH 0x073) truly armed
    kFpListenWaitLift        = 2, // Finger on sensor / transient; worker polling independent wait-lift to arm
    kFpListenImmediateSample = 3, // Sensor already latched image (ftc==4); worker processing immediately
    kFpListenFailed          = 4  // Hardware start/arm failed; session rolled back and cleaned up
};

// Kernel worker follow-up action codes (shared between PdxFpF1Probe backend & PdxFpUserClient worker)
enum PdxFpWorkerAction {
    kFpWorkNone               = 0, // Idle or waiting for WOT IRQ
    kFpWorkProcessImmediate   = 1, // Latched ftc==4 sample ready; process without waiting for IRQ
    kFpWorkWaitLiftThenRearm  = 2, // Poll independent 0x0011(2)/0x0021(2) -> FingerOff -> re-arm WOT
    kFpWorkWaitLiftThenEndVer = 3, // Post-match / one-shot presence: poll 0x0021(2) -> FingerOff -> verifyEnd
    kFpWorkRearmNow           = 4  // Re-arm WOT immediately (e.g. non-effective img=22 frame)
};

// Match request modes
enum PdxFpMatchMode {
    kFpMatchModeLockscreen = 0,
    kFpMatchModeApp        = 1
};

// State machine stage codes reported in FpStateOut.stage
enum PdxFpStageCode {
    kFpStageIdle       = 0,
    kFpStageReady      = 1,
    kFpStageMatchArmed = 2,
    kFpStageEnrolling  = 3,
    kFpStageError      = 4
};

// Fixed-size ABI v2 structures (zero implicit padding, verified via static_assert)
typedef struct FpStateOut {
    uint32_t magic;
    uint32_t ver;
    uint32_t init;
    uint32_t stage;
    uint32_t wotArmed;
    uint32_t spiOpen;
    uint32_t enrolledCount;
    uint32_t vfsFiles;
    uint32_t vfsUsed;
    int32_t  lastRc;
    int32_t  lastTaRet;
    uint32_t rpmbDenyCnt;
    uint32_t wcDelta;
    uint32_t fingerOn;
    uint32_t lockedScreen;
    uint32_t displaySleeping;
    uint32_t activeOpGen;
    uint32_t hwListenState;
} FpStateOut;

typedef struct FpListOut {
    int32_t  rc;
    uint32_t count;
    uint32_t valid;
    uint32_t fids[PDX_FP_MAX_TEMPLATES];
    uint8_t  flags[PDX_FP_MAX_TEMPLATES];
    uint8_t  reserved[2];
    uint8_t  dbUuid[16];
} FpListOut;

typedef struct FpMatchStartReq {
    uint32_t abiVer;
    uint32_t flags;
    uint32_t mode;
    uint32_t opGen;
} FpMatchStartReq;

typedef struct FpStopReq {
    uint32_t abiVer;
    uint32_t expectedOpGen;
} FpStopReq;

typedef struct FpRcRsp {
    int32_t  rc;
    uint32_t listenState;
    uint32_t opGen;
} FpRcRsp;

typedef struct FpEnrollStartReq {
    uint32_t abiVer;
    uint32_t userId;
    uint32_t slotHint;
    uint32_t opGen;
} FpEnrollStartReq;

typedef struct FpDeleteReq {
    uint32_t abiVer;
    uint32_t fid;
    uint32_t deleteAll;
} FpDeleteReq;

typedef struct FpDeleteRsp {
    int32_t  rc;
    uint32_t deleted;
    uint32_t remain;
} FpDeleteRsp;

typedef struct FpEvent {
    uint64_t seq;
    uint64_t timestampNs;
    uint32_t type;
    uint32_t code;
    uint32_t fid;
    uint32_t pct;
    uint32_t imgStatus;
    uint32_t ftm;
    uint32_t ftx;
    uint32_t pwrSuppressed;
    uint32_t wcDelta;
    uint32_t evtFlags;
    uint32_t opGen;
    uint32_t phase;
} FpEvent;

// Observation only. Never feeds back into authentication or power policy.
typedef struct FpUiTrace6 { uint32_t code, seq, state, detail; } FpUiTrace6;
#define PDX_FP_EVT_FLAG_LOCK_REQUEST (1U << 6)
typedef struct FpPwrGuardReq {
    uint64_t eventNs;
    uint32_t holdDurationMs;
    uint32_t abiVer;
} FpPwrGuardReq;

typedef struct FpPwrGuardRsp {
    uint32_t suppressSleep;
} FpPwrGuardRsp;

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L) && !defined(__cplusplus)
_Static_assert(sizeof(FpStateOut)       == 72, "FpStateOut ABI v2 size mismatch");
_Static_assert(sizeof(FpListOut)        == 80, "FpListOut ABI v2 size mismatch");
_Static_assert(sizeof(FpMatchStartReq)  == 16, "FpMatchStartReq ABI v2 size mismatch");
_Static_assert(sizeof(FpStopReq)        == 8,  "FpStopReq ABI v2 size mismatch");
_Static_assert(sizeof(FpRcRsp)          == 12, "FpRcRsp ABI v2 size mismatch");
_Static_assert(sizeof(FpEnrollStartReq) == 16, "FpEnrollStartReq ABI v2 size mismatch");
_Static_assert(sizeof(FpDeleteReq)      == 12, "FpDeleteReq ABI v2 size mismatch");
_Static_assert(sizeof(FpDeleteRsp)      == 12, "FpDeleteRsp ABI v2 size mismatch");
_Static_assert(sizeof(FpEvent)          == 64, "FpEvent ABI v2 size mismatch");
_Static_assert(sizeof(FpPwrGuardReq)    == 16, "FpPwrGuardReq ABI v2 size mismatch");
_Static_assert(sizeof(FpPwrGuardRsp)    == 4,  "FpPwrGuardRsp ABI v2 size mismatch");
#endif

/* ------------------------------------------------------------------------
 * Shared C helpers (kernel C++, test C++, and both ObjC dylibs include these)
 * ------------------------------------------------------------------------ */

/* P1-27 (R6): ONE retry/backoff schedule for every userspace IOKit retry loop
 * (biometrickitd + SpringBoard observer registration and SpringBoard service open):
 * attempt 0..7 -> 1, 2, 4, 8, 16, 30, 30, 30 s; attempt >= 8 -> 0 (give up). */
#define PDX_FP_RETRY_MAX_ATTEMPTS  8U
#define PDX_FP_RETRY_MAX_DELAY_MS  30000U
static inline uint32_t pdx_fp_retry_delay_ms(uint32_t attempt) {
    if (attempt >= PDX_FP_RETRY_MAX_ATTEMPTS) return 0U;
    const uint32_t shift = (attempt < 5U) ? attempt : 5U;
    const uint32_t ms = 1000U << shift;
    return (ms > PDX_FP_RETRY_MAX_DELAY_MS) ? PDX_FP_RETRY_MAX_DELAY_MS : ms;
}

/* N-C (R6): a WaitLift reply from rearm right after a confirmed lift is only a "flap" when it
 * arrives within PDX_FP_REARM_FLAP_WINDOW_NS of the previous WaitLift reply (sensor/criteria
 * disagreement loop at poll cadence). A genuine re-touch (finger rests >= window) restarts
 * the streak, so fast enrollment taps never abort the session. */
#define PDX_FP_REARM_FLAP_WINDOW_NS  150000000ULL /* 150 ms ~= 3 lift polls */
#define PDX_FP_REARM_FLAP_MAX        8U           /* > 8 consecutive flaps => -16 */
static inline uint32_t pdx_fp_next_rearm_flap_count(uint32_t prevCount, uint64_t prevNs, uint64_t nowNs) {
    if (prevNs == 0ULL || nowNs < prevNs || (nowNs - prevNs) > PDX_FP_REARM_FLAP_WINDOW_NS) return 1U;
    return (prevCount >= 0xFFFFFFF0U) ? prevCount : (prevCount + 1U);
}

#ifdef __cplusplus
} // extern "C"

namespace pdx_fp_bridge {

// ============================================================================
// 2. Compile-Time ABI v2 Lock (sizeof + offsetof)
// ============================================================================

static_assert(PDX_FP_BRIDGE_ABI_VERSION == 2U, "ABI version must be 2");

static_assert(sizeof(FpStateOut) == 72U, "FpStateOut must be 72 bytes");
static_assert(offsetof(FpStateOut, magic) == 0U, "FpStateOut.magic offset");
static_assert(offsetof(FpStateOut, ver) == 4U, "FpStateOut.ver offset");
static_assert(offsetof(FpStateOut, init) == 8U, "FpStateOut.init offset");
static_assert(offsetof(FpStateOut, stage) == 12U, "FpStateOut.stage offset");
static_assert(offsetof(FpStateOut, wotArmed) == 16U, "FpStateOut.wotArmed offset");
static_assert(offsetof(FpStateOut, spiOpen) == 20U, "FpStateOut.spiOpen offset");
static_assert(offsetof(FpStateOut, enrolledCount) == 24U, "FpStateOut.enrolledCount offset");
static_assert(offsetof(FpStateOut, vfsFiles) == 28U, "FpStateOut.vfsFiles offset");
static_assert(offsetof(FpStateOut, vfsUsed) == 32U, "FpStateOut.vfsUsed offset");
static_assert(offsetof(FpStateOut, lastRc) == 36U, "FpStateOut.lastRc offset");
static_assert(offsetof(FpStateOut, lastTaRet) == 40U, "FpStateOut.lastTaRet offset");
static_assert(offsetof(FpStateOut, rpmbDenyCnt) == 44U, "FpStateOut.rpmbDenyCnt offset");
static_assert(offsetof(FpStateOut, wcDelta) == 48U, "FpStateOut.wcDelta offset");
static_assert(offsetof(FpStateOut, fingerOn) == 52U, "FpStateOut.fingerOn offset");
static_assert(offsetof(FpStateOut, lockedScreen) == 56U, "FpStateOut.lockedScreen offset");
static_assert(offsetof(FpStateOut, displaySleeping) == 60U, "FpStateOut.displaySleeping offset");
static_assert(offsetof(FpStateOut, activeOpGen) == 64U, "FpStateOut.activeOpGen offset");
static_assert(offsetof(FpStateOut, hwListenState) == 68U, "FpStateOut.hwListenState offset");

static_assert(sizeof(FpListOut) == 80U, "FpListOut must be 80 bytes");
static_assert(offsetof(FpListOut, rc) == 0U, "FpListOut.rc offset");
static_assert(offsetof(FpListOut, count) == 4U, "FpListOut.count offset");
static_assert(offsetof(FpListOut, valid) == 8U, "FpListOut.valid offset");
static_assert(offsetof(FpListOut, fids) == 12U, "FpListOut.fids offset");
static_assert(offsetof(FpListOut, flags) == 52U, "FpListOut.flags offset");
static_assert(offsetof(FpListOut, reserved) == 62U, "FpListOut.reserved offset");
static_assert(offsetof(FpListOut, dbUuid) == 64U, "FpListOut.dbUuid offset");

static_assert(sizeof(FpMatchStartReq) == 16U, "FpMatchStartReq must be 16 bytes");
static_assert(offsetof(FpMatchStartReq, abiVer) == 0U, "FpMatchStartReq.abiVer offset");
static_assert(offsetof(FpMatchStartReq, flags) == 4U, "FpMatchStartReq.flags offset");
static_assert(offsetof(FpMatchStartReq, mode) == 8U, "FpMatchStartReq.mode offset");
static_assert(offsetof(FpMatchStartReq, opGen) == 12U, "FpMatchStartReq.opGen offset");

static_assert(sizeof(FpStopReq) == 8U, "FpStopReq must be 8 bytes");
static_assert(offsetof(FpStopReq, abiVer) == 0U, "FpStopReq.abiVer offset");
static_assert(offsetof(FpStopReq, expectedOpGen) == 4U, "FpStopReq.expectedOpGen offset");

static_assert(sizeof(FpRcRsp) == 12U, "FpRcRsp must be 12 bytes");
static_assert(offsetof(FpRcRsp, rc) == 0U, "FpRcRsp.rc offset");
static_assert(offsetof(FpRcRsp, listenState) == 4U, "FpRcRsp.listenState offset");
static_assert(offsetof(FpRcRsp, opGen) == 8U, "FpRcRsp.opGen offset");

static_assert(sizeof(FpEnrollStartReq) == 16U, "FpEnrollStartReq must be 16 bytes");
static_assert(offsetof(FpEnrollStartReq, abiVer) == 0U, "FpEnrollStartReq.abiVer offset");
static_assert(offsetof(FpEnrollStartReq, userId) == 4U, "FpEnrollStartReq.userId offset");
static_assert(offsetof(FpEnrollStartReq, slotHint) == 8U, "FpEnrollStartReq.slotHint offset");
static_assert(offsetof(FpEnrollStartReq, opGen) == 12U, "FpEnrollStartReq.opGen offset");

static_assert(sizeof(FpDeleteReq) == 12U, "FpDeleteReq must be 12 bytes");
static_assert(offsetof(FpDeleteReq, abiVer) == 0U, "FpDeleteReq.abiVer offset");
static_assert(offsetof(FpDeleteReq, fid) == 4U, "FpDeleteReq.fid offset");
static_assert(offsetof(FpDeleteReq, deleteAll) == 8U, "FpDeleteReq.deleteAll offset");

static_assert(sizeof(FpDeleteRsp) == 12U, "FpDeleteRsp must be 12 bytes");
static_assert(offsetof(FpDeleteRsp, rc) == 0U, "FpDeleteRsp.rc offset");
static_assert(offsetof(FpDeleteRsp, deleted) == 4U, "FpDeleteRsp.deleted offset");
static_assert(offsetof(FpDeleteRsp, remain) == 8U, "FpDeleteRsp.remain offset");

static_assert(sizeof(FpEvent) == 64U, "FpEvent must be 64 bytes");
static_assert(offsetof(FpEvent, seq) == 0U, "FpEvent.seq offset");
static_assert(offsetof(FpEvent, timestampNs) == 8U, "FpEvent.timestampNs offset");
static_assert(offsetof(FpEvent, type) == 16U, "FpEvent.type offset");
static_assert(offsetof(FpEvent, code) == 20U, "FpEvent.code offset");
static_assert(offsetof(FpEvent, fid) == 24U, "FpEvent.fid offset");
static_assert(offsetof(FpEvent, pct) == 28U, "FpEvent.pct offset");
static_assert(offsetof(FpEvent, imgStatus) == 32U, "FpEvent.imgStatus offset");
static_assert(offsetof(FpEvent, ftm) == 36U, "FpEvent.ftm offset");
static_assert(offsetof(FpEvent, ftx) == 40U, "FpEvent.ftx offset");
static_assert(offsetof(FpEvent, pwrSuppressed) == 44U, "FpEvent.pwrSuppressed offset");
static_assert(offsetof(FpEvent, wcDelta) == 48U, "FpEvent.wcDelta offset");
static_assert(offsetof(FpEvent, evtFlags) == 52U, "FpEvent.evtFlags offset");
static_assert(offsetof(FpEvent, opGen) == 56U, "FpEvent.opGen offset");
static_assert(offsetof(FpEvent, phase) == 60U, "FpEvent.phase offset");

static_assert(sizeof(FpPwrGuardReq) == 16U, "FpPwrGuardReq must be 16 bytes");
static_assert(offsetof(FpPwrGuardReq, eventNs) == 0U, "FpPwrGuardReq.eventNs offset");
static_assert(offsetof(FpPwrGuardReq, holdDurationMs) == 8U, "FpPwrGuardReq.holdDurationMs offset");
static_assert(offsetof(FpPwrGuardReq, abiVer) == 12U, "FpPwrGuardReq.abiVer offset");

static_assert(sizeof(FpPwrGuardRsp) == 4U, "FpPwrGuardRsp must be 4 bytes");
static_assert(offsetof(FpPwrGuardRsp, suppressSleep) == 0U, "FpPwrGuardRsp.suppressSleep offset");

static_assert((PDX_FP_EVENT_RING_SIZE & (PDX_FP_EVENT_RING_SIZE - 1U)) == 0U,
              "Event ring size must be a power of two");

// ============================================================================
// 3. Security Scrubbing, Zero-Leak Inspection, Access Control & ABI Validation
// ============================================================================

static inline void fpSecureZero(void *ptr, size_t len) {
    if (!ptr || len == 0U) return;
    volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0U;
    }
    __asm__ volatile("" : : "r"(ptr) : "memory");
}

static inline bool fpBufferIsAllZero(const void *ptr, size_t len) {
    if (!ptr) return true;
    const uint8_t *p = static_cast<const uint8_t *>(ptr);
    uint8_t acc = 0U;
    for (size_t i = 0; i < len; ++i) {
        acc |= p[i];
    }
    return acc == 0U;
}

static inline bool fpBufferHasForbiddenHatTag(const uint8_t *buf, size_t len) {
    if (!buf || len < 4U) return false;
    for (size_t i = 0; i + 4U <= len; ++i) {
        const uint32_t tag = static_cast<uint32_t>(buf[i])
                           | (static_cast<uint32_t>(buf[i + 1U]) << 8)
                           | (static_cast<uint32_t>(buf[i + 2U]) << 16)
                           | (static_cast<uint32_t>(buf[i + 3U]) << 24);
        if (tag == PDX_FP_FORBIDDEN_HAT_TAG) {
            return true;
        }
    }
    return false;
}

// Low-level bix_agent finger-off image bitmask check: {0, 1, 2, 4, 17}.
// NOTE (P0-30): Only valid when evaluated in kFpPhaseWaitLift (0x0011(2) / 0x0021(2))!
static inline bool fpIsFingerOffImg(uint32_t imgStatus) {
    return (imgStatus < 18U) && (((1U << imgStatus) & PDX_FP_FINGER_OFF_IMG_MASK) != 0U);
}

// P0-30: Strict semantic gate for real finger lift.
// Capture-phase 0x0021(1)/(3) img==0 (valid matched image!) MUST NEVER report finger-off!
// Only independent 0x0011(2)/0x0021(2) (kFpPhaseWaitLift) with rc==0, img in 0x00020017, AND gpio40==0
// confirms real finger removal (matching b13 real-hand evidence 5/5 match + 5/5 nomatch + 19/19 enroll).
static inline bool fpIsIndependentFingerLiftConfirmed(uint32_t phase,
                                                      int32_t rc,
                                                      uint32_t imgStatus,
                                                      uint32_t gpio40Lvl) {
    if (phase != kFpPhaseWaitLift) return false;
    if (rc != 0) return false;
    if (gpio40Lvl != 0U) return false;
    return fpIsFingerOffImg(imgStatus);
}

// P1-32: Strictly monotonic enrollment progress tracker (eliminates 15% -> 0% -> 20% THL regression).
struct FpEnrollProgressTracker {
    uint32_t maxValidPct = 0U;
    uint32_t validSamples = 0U;

    void reset() {
        maxValidPct = 0U;
        validSamples = 0U;
    }

    // Evaluates a raw 0x0011 step response.
    // Returns true iff a progress/completion event should be emitted to userland.
    // THL recalibration (wotArmed==1, pct==0) and non-effective capture frames (ftx==0)
    // NEVER regress maxValidPct and NEVER emit spurious 0% progress!
    bool evaluateStep(bool wotArmed,
                      bool committed,
                      uint32_t ftx,
                      uint32_t rawPct,
                      uint32_t *outEmitPct) {
        if (committed) {
            maxValidPct = 100U;
            ++validSamples;
            if (outEmitPct) *outEmitPct = 100U;
            return true;
        }
        if (wotArmed) {
            // THL auto-recalibration re-armed WOT (0x8004(0) + GPIO40 0x073); rawPct is 0 (unqueried).
            if (outEmitPct) *outEmitPct = maxValidPct;
            return false;
        }
        if (ftx >= 1U && ftx <= 5U) {
            const uint32_t clamped = (rawPct <= 100U) ? rawPct : 100U;
            if (clamped > maxValidPct) {
                maxValidPct = clamped;
            }
            ++validSamples;
            if (outEmitPct) *outEmitPct = maxValidPct;
            return true;
        }
        // Non-effective capture frame (e.g. b13 line 34 img=22 ftc=2 ftx=0 wot_armed=0): do not regress!
        if (outEmitPct) *outEmitPct = maxValidPct;
        return false;
    }
};

// P1-13: Exact 0x01022005 registration-table set-difference for newly committed fid.
// Correctly identifies reused lower slots (e.g. slot 0 reused while slot 1 holds older fid!).
static inline uint32_t fpDiffNewEnrolledFid(const uint32_t preFids[PDX_FP_MAX_TEMPLATES],
                                            const uint32_t postFids[PDX_FP_MAX_TEMPLATES],
                                            uint32_t nextEnrollFidHint) {
    if (!postFids) return 0U;
    uint32_t found = 0U;
    uint32_t diffCount = 0U;
    for (uint32_t i = 0; i < PDX_FP_MAX_TEMPLATES; ++i) {
        const uint32_t cand = postFids[i];
        if (cand == 0U) continue;
        bool existed = false;
        if (preFids) {
            for (uint32_t j = 0; j < PDX_FP_MAX_TEMPLATES; ++j) {
                if (preFids[j] == cand) {
                    existed = true;
                    break;
                }
            }
        }
        if (!existed) {
            if (nextEnrollFidHint != 0U && cand == nextEnrollFidHint) {
                return cand;
            }
            found = cand;
            ++diffCount;
        }
    }
    if (diffCount >= 1U) {
        return found;
    }
    if (nextEnrollFidHint != 0U) {
        for (uint32_t i = 0; i < PDX_FP_MAX_TEMPLATES; ++i) {
            if (postFids[i] == nextEnrollFidHint) {
                return nextEnrollFidHint;
            }
        }
    }
    return 0U;
}

static inline bool fpStrEqExact(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) return false;
        ++i;
    }
    return a[i] == b[i];
}

// Strict client authentication: ONLY biometrickitd, SpringBoard, or uid == 0.
static inline bool fpClientProcessAllowed(const char *procName, uint32_t uid) {
    if (uid == 0U) return true;
    if (!procName || procName[0] == '\0') return false;
    return fpStrEqExact(procName, "biometrickitd") ||
           fpStrEqExact(procName, "SpringBoard");
}

// Strict write-slot ownership: SpringBoard is a read-only UI observer and can NEVER
// preempt or starve biometrickitd (libBKDM1.dylib) from the single active writer slot.
static inline bool fpClientCanWrite(const char *procName, uint32_t uid) {
    if (procName && fpStrEqExact(procName, "SpringBoard")) return false;
    if (uid == 0U) return true;
    if (!procName || procName[0] == '\0') return false;
    return fpStrEqExact(procName, "biometrickitd");
}

static inline uint32_t fpPowerKeyHoldMs(uint64_t downNs, uint64_t nowNs) {
    if (downNs == 0ULL || nowNs < downNs) return 0U;
    const uint64_t diffMs = (nowNs - downNs) / 1000000ULL;
    return (diffMs > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : static_cast<uint32_t>(diffMs);
}

static inline uint64_t fpPowerKeyHoldNs(uint64_t downNs, uint64_t nowNs) {
    if (downNs == 0ULL || nowNs < downNs) return 0ULL;
    return nowNs - downNs;
}

// Strict IOExternalMethodDispatch contract verification (shared by kernel & tests).
struct FpMethodSpec {
    uint32_t scalarIn;
    uint32_t structInSize;
    uint32_t scalarOut;
    uint32_t structOutSize;
};

static inline bool fpGetMethodSpec(uint32_t selector, FpMethodSpec *out) {
    if (!out || selector >= kFpSelCount) return false;
    static const FpMethodSpec kSpecs[kFpSelCount] = {
        /* 0 kFpSelGetState      */ { 0U, 0U,                              0U, static_cast<uint32_t>(sizeof(FpStateOut))    },
        /* 1 kFpSelListTemplates */ { 0U, 0U,                              0U, static_cast<uint32_t>(sizeof(FpListOut))     },
        /* 2 kFpSelStartMatch    */ { 0U, static_cast<uint32_t>(sizeof(FpMatchStartReq)),  0U, static_cast<uint32_t>(sizeof(FpRcRsp))       },
        /* 3 kFpSelStop          */ { 0U, static_cast<uint32_t>(sizeof(FpStopReq)),        0U, static_cast<uint32_t>(sizeof(FpRcRsp))       },
        /* 4 kFpSelEnrollStart   */ { 0U, static_cast<uint32_t>(sizeof(FpEnrollStartReq)), 0U, static_cast<uint32_t>(sizeof(FpRcRsp))       },
        /* 5 kFpSelDelete        */ { 0U, static_cast<uint32_t>(sizeof(FpDeleteReq)),      0U, static_cast<uint32_t>(sizeof(FpDeleteRsp))   },
        /* 6 kFpSelPollEvent     */ { 0U, 0U,                              0U, static_cast<uint32_t>(sizeof(FpEvent))       },
        /* 7 kFpSelQueryPwrGuard */ { 0U, static_cast<uint32_t>(sizeof(FpPwrGuardReq)),    0U, static_cast<uint32_t>(sizeof(FpPwrGuardRsp)) },
        /* 8 kFpSelUiTrace */ {0U, static_cast<uint32_t>(sizeof(FpUiTrace6)), 0U, 0U},
    };
    *out = kSpecs[selector];
    return true;
}

static inline bool fpValidateExternalMethod(uint32_t selector,
                                            uint32_t scalarInCount,
                                            size_t structInSize,
                                            uint32_t scalarOutCount,
                                            size_t structOutSize) {
    FpMethodSpec spec = {};
    if (!fpGetMethodSpec(selector, &spec)) return false;
    return scalarInCount  == spec.scalarIn &&
           structInSize   == static_cast<size_t>(spec.structInSize) &&
           scalarOutCount == spec.scalarOut &&
           structOutSize  == static_cast<size_t>(spec.structOutSize);
}

static inline bool fpValidateAbiVersion(uint32_t abiVer) {
    return abiVer == PDX_FP_BRIDGE_ABI_VERSION;
}

static inline bool fpValidateMatchStartReq(const FpMatchStartReq &req) {
    if (!fpValidateAbiVersion(req.abiVer)) return false;
    if (req.mode != kFpMatchModeLockscreen && req.mode != kFpMatchModeApp) return false;
    if ((req.flags & ~PDX_FP_MATCH_FLAG_VALID_MASK) != 0U) return false;
    if (req.opGen == 0U) return false;
    return true;
}

static inline bool fpValidateStopReq(const FpStopReq &req) {
    return fpValidateAbiVersion(req.abiVer);
}

static inline bool fpValidateEnrollStartReq(const FpEnrollStartReq &req) {
    if (!fpValidateAbiVersion(req.abiVer)) return false;
    if (req.slotHint > PDX_FP_MAX_TEMPLATES) return false;
    if (req.opGen == 0U) return false;
    return true;
}

static inline bool fpValidateDeleteReq(const FpDeleteReq &req) {
    if (!fpValidateAbiVersion(req.abiVer)) return false;
    if (req.deleteAll > 1U) return false;
    if (req.deleteAll == 0U && req.fid == 0U) return false;
    return true;
}

static inline bool fpValidatePwrGuardReq(const FpPwrGuardReq &req) {
    return fpValidateAbiVersion(req.abiVer);
}

// ============================================================================
// 4. 32-Slot Fixed-Capacity Event Ring (Zero Heap, Monotonic seq, Overflow Stats)
// ============================================================================

struct FpEventRing {
    FpEvent  slots[PDX_FP_EVENT_RING_SIZE] = {};
    uint32_t head          = 0U;   // Read cursor (unbounded modulo 32)
    uint32_t tail          = 0U;   // Write cursor (unbounded modulo 32)
    uint64_t nextSeq       = 1ULL; // Monotonic 1-based sequence number
    uint32_t overflowCount = 0U;   // Number of oldest events evicted due to full ring
    uint32_t pushedCount   = 0U;
    uint32_t poppedCount   = 0U;

    void reset() {
        memset(slots, 0, sizeof(slots));
        head = 0U;
        tail = 0U;
        nextSeq = 1ULL;
        overflowCount = 0U;
        pushedCount = 0U;
        poppedCount = 0U;
    }

    uint32_t count() const {
        return tail - head;
    }

    bool isEmpty() const {
        return head == tail;
    }

    bool isFull() const {
        return (tail - head) >= PDX_FP_EVENT_RING_SIZE;
    }

    uint64_t oldestSeq() const {
        if (head == tail) return nextSeq;
        return slots[head & PDX_FP_EVENT_RING_MASK].seq;
    }

    bool hasMoreAfter(uint64_t cursorSeq) const {
        return (head != tail) && (cursorSeq < nextSeq);
    }

    // Push event (overwrites oldest if full so latest unlock/security event is never lost).
    // Returns assigned monotonic sequence number (P2-20: callers MUST pass this exact seq to Mach notify).
    uint64_t push(const FpEvent &inEvt) {
        if ((tail - head) >= PDX_FP_EVENT_RING_SIZE) {
            ++head;
            ++overflowCount;
        }
        FpEvent copy = inEvt;
        copy.seq = nextSeq++;
        slots[tail & PDX_FP_EVENT_RING_MASK] = copy;
        ++tail;
        ++pushedCount;
        return copy.seq;
    }

    // Non-destructive peek for a client cursor (used by P1-34 initial notify & P1-24 batch re-notify).
    bool peekForCursor(uint64_t cursorSeq, FpEvent *outEvt) const {
        if (!outEvt || head == tail || cursorSeq >= nextSeq) return false;
        const uint32_t avail = tail - head;
        const uint64_t firstSeq = slots[head & PDX_FP_EVENT_RING_MASK].seq;
        const uint64_t targetSeq = (cursorSeq < firstSeq) ? firstSeq : cursorSeq;
        for (uint32_t i = 0; i < avail; ++i) {
            const FpEvent &cand = slots[(head + i) & PDX_FP_EVENT_RING_MASK];
            if (cand.seq >= targetSeq) {
                *outEvt = cand;
                return true;
            }
        }
        return false;
    }

    // Non-destructive per-client cursor pop: allows multiple independent consumers
    // (biometrickitd + SpringBoard) to receive EVERY event without stealing from each other.
    // Sets PDX_FP_EVT_FLAG_RING_DROPPED on fast-forward and PDX_FP_EVT_FLAG_MORE_PENDING when more remain.
    bool popForCursor(uint64_t *cursorSeq, FpEvent *outEvt, bool *outHasMore = nullptr) {
        if (!cursorSeq || !outEvt) return false;
        if (outHasMore) *outHasMore = false;
        if (head == tail || *cursorSeq >= nextSeq) {
            memset(outEvt, 0, sizeof(*outEvt));
            return false;
        }
        const uint32_t avail = tail - head;
        bool dropped = false;
        const uint64_t firstSeq = slots[head & PDX_FP_EVENT_RING_MASK].seq;
        if (*cursorSeq < firstSeq) {
            *cursorSeq = firstSeq;
            dropped = true;
        }
        for (uint32_t i = 0; i < avail; ++i) {
            const FpEvent &cand = slots[(head + i) & PDX_FP_EVENT_RING_MASK];
            if (cand.seq >= *cursorSeq) {
                *outEvt = cand;
                outEvt->evtFlags &= ~(PDX_FP_EVT_FLAG_RING_DROPPED | PDX_FP_EVT_FLAG_MORE_PENDING);
                if (dropped) {
                    outEvt->evtFlags |= PDX_FP_EVT_FLAG_RING_DROPPED;
                }
                *cursorSeq = cand.seq + 1ULL;
                ++poppedCount;
                const bool more = (*cursorSeq < nextSeq);
                if (more) {
                    outEvt->evtFlags |= PDX_FP_EVT_FLAG_MORE_PENDING;
                }
                if (outHasMore) *outHasMore = more;
                return true;
            }
        }
        memset(outEvt, 0, sizeof(*outEvt));
        return false;
    }

    bool pop(FpEvent *outEvt) {
        if (!outEvt) return false;
        if (head == tail) {
            memset(outEvt, 0, sizeof(*outEvt));
            return false;
        }
        *outEvt = slots[head & PDX_FP_EVENT_RING_MASK];
        ++head;
        ++poppedCount;
        return true;
    }

    bool peek(FpEvent *outEvt) const {
        if (!outEvt || head == tail) return false;
        *outEvt = slots[head & PDX_FP_EVENT_RING_MASK];
        return true;
    }
};

// ============================================================================
// 5. 800 ms Bidirectional Power-Key Anti-Conflict Arbitration State Machine
//    Strictly implements audit-f3-architecture.md §4.3 + P0-30 + P1-35
// ============================================================================

static constexpr uint32_t kFpFrameDelayMs = 30U;
// Probe latency is already spent between frames. Never pay it twice.
static inline uint32_t fpRemainingDelayUs(uint64_t elapsedUs, uint32_t targetUs) {
    return elapsedUs < targetUs ? targetUs - static_cast<uint32_t>(elapsedUs) : 0U;
}
static inline bool fpRetryFrame(uint32_t frames, int rc, bool done, bool armed,
                                bool contact, bool cancelled) {
    return frames < 3U && rc == 0 && !done && !armed && contact && !cancelled;
}

static inline bool fpNeedsPowerPulse(bool sleeping, bool samePress) {
    return sleeping && !samePress;
}

// WOT interrupt level is not an independent contact sensor after SPI acknowledgement.
static inline bool fpRetryAfterProbe6(uint32_t frames, int rc, bool valid,
                                    uint32_t img, uint32_t pin, bool cancel) {
    return frames < 3U && !cancel && rc == 0 && valid &&
           !fpIsIndependentFingerLiftConfirmed(kFpPhaseWaitLift,rc,img,pin);
}

static inline bool fpConsumeLiftBudget(bool &budget, int rc, bool contact) {
    const bool take = budget && rc == -16 && contact;
    budget = false;
    return take;
}

struct FpMatchDecision {
    bool unlockAllowed;
    bool wakeDisplay;
    bool suppressPwrSleep;
    bool rejectWcDelta;
    bool samePressWakeUnlock;
};

struct FpPowerArbitrator {
    bool     displaySleeping              = false;
    bool     screenLocked                 = true;
    bool     wotArmed                     = false;
    bool     awaitFingerOff               = false;
    bool     pwrPressed                   = false;
    uint64_t suppressPwrSleepFromNs       = 0ULL;
    uint64_t suppressPwrSleepUntilNs      = 0ULL;
    uint64_t lastPwrWakeNs                = 0ULL;
    uint64_t lastMatchNs                  = 0ULL;
    uint64_t pwrDownNs                    = 0ULL;
    uint32_t suppressCount                = 0U;
    uint32_t longPressBypassCount         = 0U;
    uint32_t rearmBlockedByFingerOffCount = 0U;
    uint32_t wcDeltaRejectCount           = 0U;

    void reset(bool sleeping = false, bool locked = true) {
        displaySleeping              = sleeping;
        screenLocked                 = locked;
        wotArmed                     = false;
        awaitFingerOff               = false;
        pwrPressed                   = false;
        suppressPwrSleepFromNs       = 0ULL;
        suppressPwrSleepUntilNs      = 0ULL;
        lastPwrWakeNs                = 0ULL;
        lastMatchNs                  = 0ULL;
        pwrDownNs                    = 0ULL;
        suppressCount                = 0U;
        longPressBypassCount         = 0U;
        rearmBlockedByFingerOffCount = 0U;
        wcDeltaRejectCount           = 0U;
    }

    void onDisplayStateChanged(bool sleeping, bool locked, uint64_t nowNs) {
        (void)nowNs;
        const bool enteringSleep = (!displaySleeping && sleeping);
        displaySleeping = sleeping;
        screenLocked    = sleeping ? true : locked;
        if (enteringSleep) {
            suppressPwrSleepFromNs  = 0ULL;
            suppressPwrSleepUntilNs = 0ULL;
            lastPwrWakeNs           = 0ULL;
        }
        if (!displaySleeping && !screenLocked) {
            wotArmed = false;
        }
    }

    void onPowerKeyPress(uint64_t nowNs) {
        pwrPressed = true;
        pwrDownNs  = nowNs;
        if (displaySleeping) {
            lastPwrWakeNs = nowNs;
        }
    }

    // Long press >= 1000 ms (force power-off / SOS) is PERMANENTLY non-suppressible!
    bool shouldSuppressPowerSleep(uint64_t eventNs, uint32_t holdDurationMs) {
        if (holdDurationMs >= PDX_FP_PWR_LONG_PRESS_MS) {
            ++longPressBypassCount;
            return false;
        }
        if (suppressPwrSleepUntilNs != 0ULL &&
            eventNs >= suppressPwrSleepFromNs &&
            eventNs <= suppressPwrSleepUntilNs) {
            ++suppressCount;
            return true;
        }
        return false;
    }

    bool onPowerKeyRelease(uint64_t nowNs) {
        const uint32_t holdMs = pwrPressed ? fpPowerKeyHoldMs(pwrDownNs, nowNs) : 0U;
        pwrPressed = false;
        pwrDownNs  = 0ULL;
        return shouldSuppressPowerSleep(nowNs, holdMs);
    }

    FpMatchDecision onWotMatch(uint32_t matchMode, uint32_t wcDelta, uint64_t nowNs) {
        FpMatchDecision d = {};
        if (wcDelta != 0U) {
            d.rejectWcDelta = true;
            ++wcDeltaRejectCount;
            return d;
        }

        lastMatchNs = nowNs;

        const bool withinPwrWake =
            (lastPwrWakeNs != 0ULL) &&
            (nowNs >= lastPwrWakeNs) &&
            ((nowNs - lastPwrWakeNs) <= PDX_FP_PWR_SUPPRESS_WINDOW_NS);

        if (displaySleeping) {
            d.unlockAllowed       = true;
            d.wakeDisplay         = true;
            d.suppressPwrSleep    = true;
            d.samePressWakeUnlock = withinPwrWake;
            suppressPwrSleepFromNs  = nowNs;
            suppressPwrSleepUntilNs = nowNs + PDX_FP_PWR_SUPPRESS_WINDOW_NS;
            awaitFingerOff          = true;
            wotArmed                = false;
            // Hardware sleep state changes only on the real display edge.
            screenLocked            = false;
            return d;
        }

        if (screenLocked) {
            d.unlockAllowed       = true;
            d.wakeDisplay         = false;
            d.suppressPwrSleep    = true;
            d.samePressWakeUnlock = withinPwrWake;
            suppressPwrSleepFromNs  = nowNs;
            suppressPwrSleepUntilNs = nowNs + PDX_FP_PWR_SUPPRESS_WINDOW_NS;
            awaitFingerOff          = true;
            wotArmed                = false;
            screenLocked            = false;
            return d;
        }

        if (matchMode == kFpMatchModeApp) {
            d.unlockAllowed       = true;
            d.wakeDisplay         = false;
            d.suppressPwrSleep    = true;
            suppressPwrSleepFromNs  = nowNs;
            suppressPwrSleepUntilNs = nowNs + PDX_FP_APP_JITTER_WINDOW_NS;
            return d;
        }

        return d;
    }

    void onWotNoMatch(uint64_t nowNs) {
        (void)nowNs;
    }

    // P0-30: Strictly requires independent WaitLift phase (0x0011(2) / 0x0021(2)) AND gpio40==0!
    bool onFingerOffSample(uint32_t phase, uint32_t imgStatus, uint32_t gpio40Lvl, uint64_t nowNs) {
        (void)nowNs;
        if (!fpIsIndependentFingerLiftConfirmed(phase, 0, imgStatus, gpio40Lvl)) {
            return false;
        }
        awaitFingerOff = false;
        return true;
    }

    bool canRearmLockscreenWot() {
        if (!displaySleeping && !screenLocked) {
            return false;
        }
        if (awaitFingerOff) {
            ++rearmBlockedByFingerOffCount;
            return false;
        }
        return true;
    }

    bool markWotArmed() {
        if (!canRearmLockscreenWot()) {
            return false;
        }
        wotArmed = true;
        return true;
    }
};

// ============================================================================
// 5b. P1-35: Jitter-Immune Physical Power-Key Long-Press (>=1000 ms) HID Helper
//     Shared 1:1 between NativeHidInput (stage3_touch_builder.py) & unit tests!
// ============================================================================

struct FpHidPowerActionOut {
    uint32_t emitCount;      // 0, 1, or 2 HID reports to dispatch in order
    uint8_t  emitMasks[2];
    bool     setTimer;
    uint32_t timerMs;
    bool     longPressBypassed;
    uint32_t bypassHoldMs;
};

static inline uint32_t fpComputeLongPressTimerMs(uint64_t elapsedNs) {
    if (elapsedNs >= PDX_FP_PWR_LONG_PRESS_NS) return 1U;
    const uint64_t remNs = PDX_FP_PWR_LONG_PRESS_NS - elapsedNs;
    // Ceiling to milliseconds, clamped [1 ms, 50 ms] so 1000 ms boundary has ZERO 20 ms overshoot!
    uint64_t remMs = (remNs + 999999ULL) / 1000000ULL;
    if (remMs == 0ULL) remMs = 1ULL;
    if (remMs > 50ULL) remMs = 50ULL;
    return static_cast<uint32_t>(remMs);
}

struct FpHidPowerButtonFsm {
    bool     pwrHeld       = false;
    bool     pwrSuppressed = false;
    uint8_t  lastRawMask   = 0U;
    uint8_t  lastSentMask  = 0U;
    uint64_t pwrDownNs     = 0ULL;

    void reset() {
        pwrHeld       = false;
        pwrSuppressed = false;
        lastRawMask   = 0U;
        lastSentMask  = 0U;
        pwrDownNs     = 0ULL;
    }

    // Processes a physical button mask change (bit 1 = 0x02 Power key, bits 0/2/3 = Volume/etc.).
    // Caller supplies suppressQueryResult ONLY on fresh Power press edge (!sleepingNow).
    FpHidPowerActionOut onButtonEvent(uint8_t rawMask,
                                      uint64_t nowNs,
                                      bool sleepingNow,
                                      bool suppressOnFreshPress) {
        FpHidPowerActionOut out = {};
        uint8_t mask = static_cast<uint8_t>(rawMask & 0x0FU);
        lastRawMask = mask;
        const bool pwrNow = (mask & 0x02U) != 0U;

        if (pwrNow && !pwrHeld) {
            pwrHeld   = true;
            pwrDownNs = nowNs;
            if (!sleepingNow && suppressOnFreshPress) {
                pwrSuppressed = true;
                out.setTimer  = true;
                out.timerMs   = fpComputeLongPressTimerMs(0ULL);
            }
        } else if (!pwrNow && pwrHeld) {
            const uint64_t heldNs = fpPowerKeyHoldNs(pwrDownNs, nowNs);
            pwrHeld   = false;
            pwrDownNs = 0ULL;
            if (pwrSuppressed) {
                pwrSuppressed = false;
                if (heldNs >= PDX_FP_PWR_LONG_PRESS_NS) {
                    // P1-35 JITTER IMMUNITY: even if timer tick was delayed by 1..50 ms and release
                    // arrived at 1000..1005 ms before tick fired, exact monotonic elapsedNs guarantees
                    // the >=1000 ms long-press is NEVER swallowed: emit Power-Down then Power-Up!
                    const uint8_t downMask = static_cast<uint8_t>(mask | 0x02U);
                    out.longPressBypassed = true;
                    out.bypassHoldMs      = static_cast<uint32_t>(heldNs / 1000000ULL);
                    out.emitMasks[out.emitCount++] = downMask;
                    out.emitMasks[out.emitCount++] = mask;
                    lastSentMask = mask;
                    return out;
                }
                if (mask == lastSentMask) {
                    return out; // Suppressed short press release with no volume key change
                }
            }
        } else if (pwrSuppressed && pwrNow) {
            const uint64_t heldNs = fpPowerKeyHoldNs(pwrDownNs, nowNs);
            if (heldNs >= PDX_FP_PWR_LONG_PRESS_NS) {
                pwrSuppressed = false;
                out.longPressBypassed = true;
                out.bypassHoldMs      = static_cast<uint32_t>(heldNs / 1000000ULL);
            }
        }

        if (pwrSuppressed && pwrNow) {
            mask = static_cast<uint8_t>(mask & ~0x02U);
            if (mask == lastSentMask) {
                return out;
            }
        }
        lastSentMask = mask;
        out.emitMasks[out.emitCount++] = mask;
        return out;
    }

    // Periodic timer tick while Power key is held & suppressed.
    FpHidPowerActionOut onTick(uint64_t nowNs) {
        FpHidPowerActionOut out = {};
        if (!pwrHeld || !pwrSuppressed) return out;
        const uint64_t heldNs = fpPowerKeyHoldNs(pwrDownNs, nowNs);
        if (heldNs >= PDX_FP_PWR_LONG_PRESS_NS) {
            pwrSuppressed = false;
            out.longPressBypassed = true;
            out.bypassHoldMs      = static_cast<uint32_t>(heldNs / 1000000ULL);
            const uint8_t outMask = static_cast<uint8_t>(lastRawMask | 0x02U);
            lastSentMask = outMask;
            out.emitMasks[out.emitCount++] = outMask;
            return out;
        }
        out.setTimer = true;
        out.timerMs  = fpComputeLongPressTimerMs(heldNs);
        return out;
    }
};

// ============================================================================
// 5c. P0-31 / P1-25 / P1-17: Serial Client Operation Ownership & Handoff Model
//     Pure C++17 mirror of libBKDM1 _opQueue state machine (verified in host tests!)
// ============================================================================

enum FpClientOpType {
    kFpClientOpNone     = 0,
    kFpClientOpMatch    = 1,
    kFpClientOpEnroll   = 2,
    kFpClientOpPresence = 3
};

struct FpOpOwnershipState {
    uint32_t nextOpGen      = 1U;
    uint32_t activeOpGen    = 0U;
    uint32_t activeOwnerId  = 0U; // 0 = none
    uint32_t activeOpType   = kFpClientOpNone;

    void reset() {
        nextOpGen     = 1U;
        activeOpGen   = 0U;
        activeOwnerId = 0U;
        activeOpType  = kFpClientOpNone;
    }

    uint32_t allocGen() {
        uint32_t g = nextOpGen++;
        if (nextOpGen == 0U) nextOpGen = 1U;
        if (g == 0U) g = nextOpGen++;
        return g;
    }

    bool isOwner(uint32_t clientId, uint32_t opGen) const {
        return activeOpGen != 0U &&
               opGen != 0U &&
               activeOpGen == opGen &&
               activeOwnerId == clientId;
    }

    // Returns true if caller owns current active op and must invoke kernel kFpSelStop.
    bool shouldCancelKernel(uint32_t clientId, uint32_t clientOwnedGen) const {
        return isOwner(clientId, clientOwnedGen);
    }

    // Complete cancel ONLY after kernel stop confirmed (P1-17: failed stop preserves/reconciles!).
    void onCancelConfirmed(uint32_t expectedOpGen) {
        if (expectedOpGen == 0U || activeOpGen == expectedOpGen) {
            activeOpGen   = 0U;
            activeOwnerId = 0U;
            activeOpType  = kFpClientOpNone;
        }
    }

    // Commit new operation AFTER prior op stopped and kernel start succeeded.
    void commitStart(uint32_t clientId, uint32_t opType, uint32_t opGen) {
        activeOpGen   = opGen;
        activeOwnerId = clientId;
        activeOpType  = opType;
    }

    // P1-33: Route incoming kernel event strictly by event's snapshot opGen!
    bool shouldDeliverEvent(const FpEvent &evt, uint32_t *outTargetClientId) const {
        if (outTargetClientId) *outTargetClientId = 0U;
        if (evt.opGen == 0U || activeOpGen == 0U) return false;
        if (evt.opGen != activeOpGen) return false; // Stale event from superseded op -> drop!
        if (outTargetClientId) *outTargetClientId = activeOwnerId;
        return true;
    }
};

// ============================================================================
// 6. Self-Contained Minimal SHA-256 & Deterministic UUID / DB-Hash Derivation
//    (Zero heap, tiny stack <= 320 B, zero template plaintext!)
// ============================================================================

class FpSha256 {
public:
    void init() {
        h_[0] = 0x6a09e667U; h_[1] = 0xbb67ae85U; h_[2] = 0x3c6ef372U; h_[3] = 0xa54ff53aU;
        h_[4] = 0x510e527fU; h_[5] = 0x9b05688cU; h_[6] = 0x1f83d9abU; h_[7] = 0x5be0cd19U;
        totalBytes_ = 0ULL;
        bufFill_ = 0U;
    }

    void update(const void *data, size_t len) {
        if (!data || len == 0U) return;
        const uint8_t *p = static_cast<const uint8_t *>(data);
        totalBytes_ += len;
        while (len > 0U) {
            const size_t take = (64U - bufFill_ < len) ? (64U - bufFill_) : len;
            memcpy(buf_ + bufFill_, p, take);
            bufFill_ += take;
            p += take;
            len -= take;
            if (bufFill_ == 64U) {
                compressBlock(buf_);
                bufFill_ = 0U;
            }
        }
    }

    void finish(uint8_t out[32]) {
        const uint64_t totalBits = totalBytes_ * 8ULL;
        uint8_t pad = 0x80U;
        update(&pad, 1U);
        uint8_t zero = 0x00U;
        while (bufFill_ != 56U) {
            update(&zero, 1U);
        }
        uint8_t lenBe[8];
        for (unsigned i = 0; i < 8U; ++i) {
            lenBe[i] = static_cast<uint8_t>((totalBits >> (56U - i * 8U)) & 0xFFU);
        }
        update(lenBe, 8U);
        for (unsigned i = 0; i < 8U; ++i) {
            out[i * 4U + 0U] = static_cast<uint8_t>((h_[i] >> 24) & 0xFFU);
            out[i * 4U + 1U] = static_cast<uint8_t>((h_[i] >> 16) & 0xFFU);
            out[i * 4U + 2U] = static_cast<uint8_t>((h_[i] >> 8)  & 0xFFU);
            out[i * 4U + 3U] = static_cast<uint8_t>(h_[i] & 0xFFU);
        }
        fpSecureZero(buf_, sizeof(buf_));
    }

private:
    uint32_t h_[8] = {};
    uint8_t  buf_[64] = {};
    uint64_t totalBytes_ = 0ULL;
    size_t   bufFill_ = 0U;

    static inline uint32_t rotr(uint32_t v, unsigned n) {
        return (v >> n) | (v << (32U - n));
    }

    void compressBlock(const uint8_t blk[64]) {
        static const uint32_t k[64] = {
            0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
            0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
            0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
            0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
            0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
            0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
            0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
            0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
        };
        uint32_t w[16];
        for (unsigned i = 0; i < 16U; ++i) {
            w[i] = (static_cast<uint32_t>(blk[i * 4U]) << 24)
                 | (static_cast<uint32_t>(blk[i * 4U + 1U]) << 16)
                 | (static_cast<uint32_t>(blk[i * 4U + 2U]) << 8)
                 | static_cast<uint32_t>(blk[i * 4U + 3U]);
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        uint32_t e = h_[4], f = h_[5], g = h_[6], h = h_[7];
        for (unsigned i = 0; i < 64U; ++i) {
            uint32_t wi;
            if (i < 16U) {
                wi = w[i];
            } else {
                const uint32_t w15 = w[(i + 1U) & 15U];
                const uint32_t w2  = w[(i + 14U) & 15U];
                const uint32_t s0  = rotr(w15, 7U) ^ rotr(w15, 18U) ^ (w15 >> 3U);
                const uint32_t s1  = rotr(w2, 17U) ^ rotr(w2, 19U)  ^ (w2 >> 10U);
                wi = w[i & 15U] + s0 + w[(i + 9U) & 15U] + s1;
                w[i & 15U] = wi;
            }
            const uint32_t S1  = rotr(e, 6U) ^ rotr(e, 11U) ^ rotr(e, 25U);
            const uint32_t ch  = (e & f) ^ ((~e) & g);
            const uint32_t t1  = h + S1 + ch + k[i] + wi;
            const uint32_t S0  = rotr(a, 2U) ^ rotr(a, 13U) ^ rotr(a, 22U);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2  = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d;
        h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
    }
};

// Deterministic RAM-VFS session DB UUID (changes per bootEpochSeed; RFC 4122 v4 bits set)
static inline void fpDeriveDbUuid(uint64_t bootEpochSeed, uint32_t userId, uint8_t outUuid[16]) {
    if (!outUuid) return;
    static const uint8_t kDomain[] = "PDX234-FP-DB-UUID-V1";
    FpSha256 sha;
    sha.init();
    sha.update(kDomain, sizeof(kDomain) - 1U);
    uint8_t le[12];
    for (unsigned i = 0; i < 8U; ++i) le[i] = static_cast<uint8_t>((bootEpochSeed >> (i * 8U)) & 0xFFU);
    for (unsigned i = 0; i < 4U; ++i) le[8U + i] = static_cast<uint8_t>((userId >> (i * 8U)) & 0xFFU);
    sha.update(le, sizeof(le));
    uint8_t digest[32];
    sha.finish(digest);
    memcpy(outUuid, digest, 16U);
    outUuid[6] = static_cast<uint8_t>((outUuid[6] & 0x0FU) | 0x40U); // version 4
    outUuid[8] = static_cast<uint8_t>((outUuid[8] & 0x3FU) | 0x80U); // RFC 4122 variant
}

// Deterministic BiometricKitIdentity UUID derived ONLY from (dbUuid, fid) — zero template bytes!
static inline void fpDeriveIdentityUuid(const uint8_t dbUuid[16], uint32_t fid, uint8_t outUuid[16]) {
    if (!dbUuid || !outUuid) return;
    static const uint8_t kDomain[] = "PDX234-FP-ID-UUID-V1";
    FpSha256 sha;
    sha.init();
    sha.update(kDomain, sizeof(kDomain) - 1U);
    sha.update(dbUuid, 16U);
    uint8_t le[4] = {
        static_cast<uint8_t>(fid & 0xFFU),
        static_cast<uint8_t>((fid >> 8) & 0xFFU),
        static_cast<uint8_t>((fid >> 16) & 0xFFU),
        static_cast<uint8_t>((fid >> 24) & 0xFFU),
    };
    sha.update(le, sizeof(le));
    uint8_t digest[32];
    sha.finish(digest);
    memcpy(outUuid, digest, 16U);
    outUuid[6] = static_cast<uint8_t>((outUuid[6] & 0x0FU) | 0x40U);
    outUuid[8] = static_cast<uint8_t>((outUuid[8] & 0x3FU) | 0x80U);
}

// Deterministic IdentitiesDatabaseHash = SHA-256(domain || dbUuid || sorted non-zero fids)
static inline void fpDeriveDbHash(const uint8_t dbUuid[16],
                                  const uint32_t fids[PDX_FP_MAX_TEMPLATES],
                                  uint32_t countHint,
                                  uint8_t outHash[32]) {
    if (!dbUuid || !outHash) return;
    (void)countHint;
    uint32_t sorted[PDX_FP_MAX_TEMPLATES] = {};
    uint32_t n = 0U;
    if (fids) {
        for (uint32_t i = 0; i < PDX_FP_MAX_TEMPLATES; ++i) {
            if (fids[i] != 0U) {
                sorted[n++] = fids[i];
            }
        }
        // Simple insertion sort (n <= 10)
        for (uint32_t i = 1U; i < n; ++i) {
            const uint32_t key = sorted[i];
            uint32_t j = i;
            while (j > 0U && sorted[j - 1U] > key) {
                sorted[j] = sorted[j - 1U];
                --j;
            }
            sorted[j] = key;
        }
    }
    static const uint8_t kDomain[] = "PDX234-FP-DB-HASH-V1";
    FpSha256 sha;
    sha.init();
    sha.update(kDomain, sizeof(kDomain) - 1U);
    sha.update(dbUuid, 16U);
    uint8_t cntLe[4] = {
        static_cast<uint8_t>(n & 0xFFU),
        static_cast<uint8_t>((n >> 8) & 0xFFU),
        static_cast<uint8_t>((n >> 16) & 0xFFU),
        static_cast<uint8_t>((n >> 24) & 0xFFU),
    };
    sha.update(cntLe, 4U);
    for (uint32_t i = 0; i < n; ++i) {
        uint8_t fidLe[4] = {
            static_cast<uint8_t>(sorted[i] & 0xFFU),
            static_cast<uint8_t>((sorted[i] >> 8) & 0xFFU),
            static_cast<uint8_t>((sorted[i] >> 16) & 0xFFU),
            static_cast<uint8_t>((sorted[i] >> 24) & 0xFFU),
        };
        sha.update(fidLe, 4U);
    }
    sha.finish(outHash);
}

} // namespace pdx_fp_bridge
#endif // __cplusplus

#endif // PDX_FP_BRIDGE_CORE_H
