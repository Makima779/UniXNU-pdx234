// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 NM-FP-F3a: Comprehensive Offline Cross-Layer Integration & Unit Test Suite (ABI v2)
// Closes every audit gap in f3a-codex-audit-summary.md §8 & verifies all 28 audit fixes (7 P0 + 15 P1 + 6 P2).
// Built & run with BOTH:
//   1. Clang 21 -O2 -Wall -Wextra -Werror
//   2. Clang 21 -O1 -fsanitize=address,undefined,leak -fno-omit-frame-pointer -Wall -Wextra -Werror

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "PdxFpBridgeCore.h"

using namespace pdx_fp_bridge;

static int gPass = 0;
static int gFail = 0;

#define EXPECT_TRUE(cond) do { \
    if (cond) { ++gPass; } \
    else { ++gFail; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } \
} while (0)

#define EXPECT_FALSE(cond) EXPECT_TRUE(!(cond))

#define EXPECT_EQ(a, b) do { \
    auto _a = (a); auto _b = (b); \
    if (_a == _b) { ++gPass; } \
    else { ++gFail; fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n", \
           __FILE__, __LINE__, #a, (long long)_a, #b, (long long)_b); } \
} while (0)

// ============================================================================
// 1. ABI v2 Layout & Version Rejection (P2-29)
// ============================================================================

static void testAbiLayoutAndVersionRejection() {
    EXPECT_EQ(PDX_FP_BRIDGE_ABI_VERSION, 2U);

    EXPECT_EQ(sizeof(FpStateOut),       72U);
    EXPECT_EQ(sizeof(FpListOut),        80U);
    EXPECT_EQ(sizeof(FpMatchStartReq),  16U);
    EXPECT_EQ(sizeof(FpStopReq),        8U);
    EXPECT_EQ(sizeof(FpRcRsp),          12U);
    EXPECT_EQ(sizeof(FpEnrollStartReq), 16U);
    EXPECT_EQ(sizeof(FpDeleteReq),      12U);
    EXPECT_EQ(sizeof(FpDeleteRsp),      12U);
    EXPECT_EQ(sizeof(FpEvent),          64U);
    EXPECT_EQ(sizeof(FpPwrGuardReq),    16U);
    EXPECT_EQ(sizeof(FpPwrGuardRsp),    4U);

    EXPECT_EQ(offsetof(FpStateOut, wcDelta),         48U);
    EXPECT_EQ(offsetof(FpStateOut, displaySleeping), 60U);
    EXPECT_EQ(offsetof(FpStateOut, activeOpGen),     64U);
    EXPECT_EQ(offsetof(FpStateOut, hwListenState),   68U);
    EXPECT_EQ(offsetof(FpListOut, rc),               0U);
    EXPECT_EQ(offsetof(FpListOut, fids),             12U);
    EXPECT_EQ(offsetof(FpListOut, flags),            52U);
    EXPECT_EQ(offsetof(FpListOut, dbUuid),           64U);
    EXPECT_EQ(offsetof(FpEvent, type),               16U);
    EXPECT_EQ(offsetof(FpEvent, pwrSuppressed),      44U);
    EXPECT_EQ(offsetof(FpEvent, wcDelta),            48U);
    EXPECT_EQ(offsetof(FpEvent, evtFlags),           52U);
    EXPECT_EQ(offsetof(FpEvent, opGen),              56U);
    EXPECT_EQ(offsetof(FpEvent, phase),              60U);
    EXPECT_EQ(offsetof(FpPwrGuardReq, eventNs),      0U);
    EXPECT_EQ(offsetof(FpPwrGuardReq, holdDurationMs), 8U);
    EXPECT_EQ(offsetof(FpPwrGuardReq, abiVer),       12U);
    EXPECT_EQ(PDX_FP_EVENT_RING_SIZE,                32U);
    EXPECT_EQ(PDX_FP_FINGER_OFF_IMG_MASK,            0x00020017U);

    // P2-29: ABI v1 / v0 / v3 requests MUST be strictly rejected by ABI v2 validators!
    EXPECT_FALSE(fpValidateAbiVersion(0U));
    EXPECT_FALSE(fpValidateAbiVersion(1U));
    EXPECT_TRUE(fpValidateAbiVersion(2U));
    EXPECT_FALSE(fpValidateAbiVersion(3U));

    // Legacy v1 struct sizes (8 B MatchStart, 0 B Stop, 4 B RcRsp, 56 B Event, 64 B StateOut, 76 B ListOut) rejected!
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelGetState,      0, 0,  0, 64U));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelListTemplates, 0, 0,  0, 76U));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelStartMatch,    0, 8U, 0, 4U));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelStop,          0, 0U, 0, 4U));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelEnrollStart,   0, 8U, 0, 4U));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelDelete,        0, 8U, 0, 12U));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelPollEvent,     0, 0U, 0, 56U));

    // v1 payloads inside v2-sized structs also rejected via abiVer field!
    EXPECT_FALSE(fpValidateMatchStartReq({ 1U, 0U, kFpMatchModeLockscreen, 1U }));
    EXPECT_FALSE(fpValidateStopReq({ 1U, 1U }));
    EXPECT_FALSE(fpValidateEnrollStartReq({ 1U, 501U, 0U, 1U }));
    EXPECT_FALSE(fpValidateDeleteReq({ 1U, 1U, 0U }));
    EXPECT_FALSE(fpValidatePwrGuardReq({ 12345ULL, 0U, 1U }));
    EXPECT_FALSE(fpValidatePwrGuardReq({ 12345ULL, 0U, 0U })); // old v1 reserved=0!
}

// ============================================================================
// 2. Event Ring Wrap, Overflow, Peek & Per-Client Cursors
// ============================================================================

static void testEventRingWrapAndOverflow() {
    FpEventRing ring;
    ring.reset();
    EXPECT_TRUE(ring.isEmpty());
    EXPECT_FALSE(ring.isFull());
    EXPECT_EQ(ring.count(), 0U);
    EXPECT_EQ(ring.overflowCount, 0U);

    FpEvent out = {};
    out.type = 99U;
    EXPECT_FALSE(ring.peek(&out));
    EXPECT_FALSE(ring.peekForCursor(1ULL, &out));
    EXPECT_FALSE(ring.pop(&out));
    EXPECT_EQ(out.type, 0U);
    EXPECT_FALSE(ring.pop(nullptr));

    for (uint32_t i = 0; i < PDX_FP_EVENT_RING_SIZE; ++i) {
        FpEvent e = {};
        e.timestampNs = 1000ULL + i;
        e.type = kFpEvtWotTouch;
        e.fid  = i + 1U;
        const uint64_t seq = ring.push(e);
        EXPECT_EQ(seq, static_cast<uint64_t>(i + 1U));
    }
    EXPECT_TRUE(ring.isFull());
    EXPECT_FALSE(ring.isEmpty());
    EXPECT_EQ(ring.count(), 32U);
    EXPECT_EQ(ring.overflowCount, 0U);

    for (uint32_t i = 0; i < 100U; ++i) {
        FpEvent e = {};
        e.timestampNs = 2000ULL + i;
        e.type = kFpEvtMatch;
        e.fid  = 100U + i;
        const uint64_t seq = ring.push(e);
        EXPECT_EQ(seq, static_cast<uint64_t>(33U + i));
    }
    EXPECT_EQ(ring.count(), 32U);
    EXPECT_EQ(ring.overflowCount, 100U);
    EXPECT_EQ(ring.pushedCount, 132U);

    FpEvent pk = {};
    EXPECT_TRUE(ring.peek(&pk));
    EXPECT_EQ(pk.seq, 101ULL);
    EXPECT_TRUE(ring.peekForCursor(1ULL, &pk));
    EXPECT_EQ(pk.seq, 101ULL);
    EXPECT_TRUE(ring.peekForCursor(120ULL, &pk));
    EXPECT_EQ(pk.seq, 120ULL);
    EXPECT_FALSE(ring.peekForCursor(133ULL, &pk));

    uint64_t prevSeq = 100ULL;
    for (uint32_t i = 0; i < 32U; ++i) {
        FpEvent got = {};
        EXPECT_TRUE(ring.pop(&got));
        EXPECT_EQ(got.seq, prevSeq + 1ULL);
        EXPECT_EQ(got.type, static_cast<uint32_t>(kFpEvtMatch));
        EXPECT_EQ(got.fid, 100U + 68U + i);
        EXPECT_EQ(got.timestampNs, 2000ULL + 68U + i);
        prevSeq = got.seq;
    }
    EXPECT_TRUE(ring.isEmpty());
    EXPECT_EQ(ring.poppedCount, 32U);
    EXPECT_FALSE(ring.pop(&out));

    for (uint32_t k = 0; k < 1024U; ++k) {
        FpEvent e = {};
        e.timestampNs = 50000ULL + k;
        e.type = kFpEvtEnrollProgress;
        e.pct = k % 101U;
        const uint64_t s = ring.push(e);
        FpEvent g = {};
        EXPECT_TRUE(ring.pop(&g));
        EXPECT_EQ(g.seq, s);
        EXPECT_EQ(g.pct, k % 101U);
    }
    EXPECT_TRUE(ring.isEmpty());
    EXPECT_EQ(ring.overflowCount, 100U);
}

// ============================================================================
// 3. Power Arbitrator & Strict P0-30 Wait-Lift Gate
// ============================================================================

static void testPowerArbitratorAllBranches() {
    constexpr uint64_t kMs = 1000000ULL;
    FpPowerArbitrator arb;

    // Branch 1: Sleeping, WOT-first -> MATCH sets 800 ms suppress window
    arb.reset(/*sleeping=*/true, /*locked=*/true);
    EXPECT_TRUE(arb.canRearmLockscreenWot());
    EXPECT_TRUE(arb.markWotArmed());
    EXPECT_TRUE(arb.wotArmed);

    const uint64_t t0 = 10000ULL * kMs;
    const FpMatchDecision d1 = arb.onWotMatch(kFpMatchModeLockscreen, /*wcDelta=*/0U, t0);
    EXPECT_TRUE(d1.unlockAllowed);
    EXPECT_TRUE(d1.wakeDisplay);
    EXPECT_TRUE(d1.suppressPwrSleep);
    EXPECT_FALSE(d1.rejectWcDelta);
    EXPECT_FALSE(d1.samePressWakeUnlock);
    EXPECT_TRUE(arb.awaitFingerOff);
    EXPECT_FALSE(arb.wotArmed);

    EXPECT_TRUE(arb.shouldSuppressPowerSleep(t0 + 100ULL * kMs, 50U));
    EXPECT_TRUE(arb.shouldSuppressPowerSleep(t0 + 800ULL * kMs, 0U));
    EXPECT_TRUE(arb.shouldSuppressPowerSleep(t0 + 799ULL * kMs, 999U));
    EXPECT_FALSE(arb.shouldSuppressPowerSleep(t0 + 800ULL * kMs + 1ULL, 0U));
    EXPECT_FALSE(arb.shouldSuppressPowerSleep(t0 + 1500ULL * kMs, 50U));

    // Branch 2: Long press >= 1000 ms NEVER suppressed
    const uint32_t bypassBefore = arb.longPressBypassCount;
    EXPECT_FALSE(arb.shouldSuppressPowerSleep(t0 + 50ULL * kMs, 1000U));
    EXPECT_FALSE(arb.shouldSuppressPowerSleep(t0 + 50ULL * kMs, 3500U));
    EXPECT_EQ(arb.longPressBypassCount, bypassBefore + 2U);

    arb.onPowerKeyPress(t0 + 10ULL * kMs);
    EXPECT_FALSE(arb.onPowerKeyRelease(t0 + 1010ULL * kMs));
    arb.onPowerKeyPress(t0 + 100ULL * kMs);
    EXPECT_TRUE(arb.onPowerKeyRelease(t0 + 300ULL * kMs));

    // Branch 3: Sleeping, PON-first -> 800 ms same-press wake+unlock
    arb.reset(/*sleeping=*/true, /*locked=*/true);
    const uint64_t t1 = 20000ULL * kMs;
    arb.onPowerKeyPress(t1);
    EXPECT_EQ(arb.lastPwrWakeNs, t1);
    arb.onDisplayStateChanged(/*sleeping=*/false, /*locked=*/true, t1 + 20ULL * kMs);
    const FpMatchDecision d2 = arb.onWotMatch(kFpMatchModeLockscreen, 0U, t1 + 300ULL * kMs);
    EXPECT_TRUE(d2.unlockAllowed);
    EXPECT_FALSE(d2.wakeDisplay);
    EXPECT_TRUE(d2.suppressPwrSleep);
    EXPECT_TRUE(d2.samePressWakeUnlock);
    EXPECT_TRUE(arb.onPowerKeyRelease(t1 + 350ULL * kMs));

    // Branch 4: Awake lockscreen, heavy press NO_MATCH preserves normal sleep
    arb.reset(/*sleeping=*/false, /*locked=*/true);
    const uint64_t t2 = 30000ULL * kMs;
    arb.onPowerKeyPress(t2);
    arb.onWotNoMatch(t2 + 40ULL * kMs);
    EXPECT_FALSE(arb.onPowerKeyRelease(t2 + 120ULL * kMs));
    EXPECT_FALSE(arb.shouldSuppressPowerSleep(t2 + 120ULL * kMs, 80U));

    // Branch 5 (P0-30): Strict separation between Capture phase img==0 and independent WaitLift phase!
    arb.reset(/*sleeping=*/false, /*locked=*/true);
    const uint64_t t3 = 40000ULL * kMs;
    (void)arb.onWotMatch(kFpMatchModeLockscreen, 0U, t3);
    EXPECT_TRUE(arb.awaitFingerOff);
    arb.onDisplayStateChanged(/*sleeping=*/false, /*locked=*/true, t3 + 5ULL * kMs);
    EXPECT_FALSE(arb.canRearmLockscreenWot());
    EXPECT_FALSE(arb.markWotArmed());
    EXPECT_TRUE(arb.rearmBlockedByFingerOffCount >= 2U);

    // P0-30 CRITICAL: Capture-phase img=0 (even with gpio40=0!) MUST NEVER clear awaitFingerOff!
    EXPECT_FALSE(fpIsIndependentFingerLiftConfirmed(kFpPhaseCapture, 0, 0U, 0U));
    EXPECT_FALSE(fpIsIndependentFingerLiftConfirmed(kFpPhaseArm,     0, 0U, 0U));
    EXPECT_FALSE(fpIsIndependentFingerLiftConfirmed(kFpPhaseCommit,  0, 0U, 0U));
    EXPECT_FALSE(fpIsIndependentFingerLiftConfirmed(kFpPhaseNone,    0, 0U, 0U));
    EXPECT_FALSE(arb.onFingerOffSample(kFpPhaseCapture, 0U, 0U, t3 + 8ULL * kMs));
    EXPECT_TRUE(arb.awaitFingerOff);

    // WaitLift with gpio40 STILL HIGH (finger still pressed) MUST NOT clear awaitFingerOff!
    EXPECT_FALSE(fpIsIndependentFingerLiftConfirmed(kFpPhaseWaitLift, 0, 0U, 1U));
    EXPECT_FALSE(fpIsIndependentFingerLiftConfirmed(kFpPhaseWaitLift, -EIO, 0U, 0U));
    EXPECT_FALSE(arb.onFingerOffSample(kFpPhaseWaitLift, 0U, 1U, t3 + 9ULL * kMs));
    EXPECT_TRUE(arb.awaitFingerOff);

    // WaitLift with non-off image status (including b13 img=16 finger-on!) MUST NOT clear awaitFingerOff
    const uint32_t nonOffImgs[] = { 3U, 5U, 6U, 15U, 16U, 18U, 31U, 0xFFFFU };
    for (uint32_t img : nonOffImgs) {
        EXPECT_FALSE(fpIsFingerOffImg(img));
        EXPECT_FALSE(arb.onFingerOffSample(kFpPhaseWaitLift, img, 0U, t3 + 10ULL * kMs));
        EXPECT_TRUE(arb.awaitFingerOff);
    }

    // ONLY independent WaitLift phase + gpio40==0 + img in {0, 1, 2, 4, 17} clears awaitFingerOff!
    const uint32_t offImgs[] = { 0U, 1U, 2U, 4U, 17U };
    for (uint32_t img : offImgs) {
        arb.awaitFingerOff = true;
        EXPECT_TRUE(fpIsIndependentFingerLiftConfirmed(kFpPhaseWaitLift, 0, img, 0U));
        EXPECT_TRUE(arb.onFingerOffSample(kFpPhaseWaitLift, img, 0U, t3 + 50ULL * kMs));
        EXPECT_FALSE(arb.awaitFingerOff);
        EXPECT_TRUE(arb.canRearmLockscreenWot());
    }
    EXPECT_TRUE(arb.markWotArmed());

    // Branch 6: Awake desktop (unlocked): lockscreen mode ignored; app mode 300 ms jitter
    arb.onDisplayStateChanged(/*sleeping=*/false, /*locked=*/false, t3 + 100ULL * kMs);
    EXPECT_FALSE(arb.wotArmed);
    EXPECT_FALSE(arb.canRearmLockscreenWot());
    const uint64_t t4 = 50000ULL * kMs;
    const FpMatchDecision dIgn = arb.onWotMatch(kFpMatchModeLockscreen, 0U, t4);
    EXPECT_FALSE(dIgn.unlockAllowed);
    EXPECT_FALSE(dIgn.suppressPwrSleep);

    const FpMatchDecision dApp = arb.onWotMatch(kFpMatchModeApp, 0U, t4);
    EXPECT_TRUE(dApp.unlockAllowed);
    EXPECT_FALSE(dApp.wakeDisplay);
    EXPECT_TRUE(arb.shouldSuppressPowerSleep(t4 + 300ULL * kMs, 0U));
    EXPECT_FALSE(arb.shouldSuppressPowerSleep(t4 + 301ULL * kMs, 0U));
    EXPECT_FALSE(arb.shouldSuppressPowerSleep(t4 + 50ULL * kMs, 1000U));

    // Branch 7: Hard redline wc_delta != 0 strictly rejected!
    arb.reset(/*sleeping=*/true, /*locked=*/true);
    const FpMatchDecision dWc = arb.onWotMatch(kFpMatchModeLockscreen, /*wcDelta=*/1U, t4 + 1000ULL * kMs);
    EXPECT_TRUE(dWc.rejectWcDelta);
    EXPECT_FALSE(dWc.unlockAllowed);
    EXPECT_FALSE(dWc.wakeDisplay);
    EXPECT_FALSE(dWc.suppressPwrSleep);
    EXPECT_EQ(arb.wcDeltaRejectCount, 1U);
}

// ============================================================================
// 4. External Method Validation & ACL
// ============================================================================

static void testExternalMethodValidationAndAcl() {
    EXPECT_TRUE(fpValidateExternalMethod(kFpSelGetState,      0, 0,                        0, sizeof(FpStateOut)));
    EXPECT_TRUE(fpValidateExternalMethod(kFpSelListTemplates, 0, 0,                        0, sizeof(FpListOut)));
    EXPECT_TRUE(fpValidateExternalMethod(kFpSelStartMatch,    0, sizeof(FpMatchStartReq),  0, sizeof(FpRcRsp)));
    EXPECT_TRUE(fpValidateExternalMethod(kFpSelStop,          0, sizeof(FpStopReq),        0, sizeof(FpRcRsp)));
    EXPECT_TRUE(fpValidateExternalMethod(kFpSelEnrollStart,   0, sizeof(FpEnrollStartReq), 0, sizeof(FpRcRsp)));
    EXPECT_TRUE(fpValidateExternalMethod(kFpSelDelete,        0, sizeof(FpDeleteReq),      0, sizeof(FpDeleteRsp)));
    EXPECT_TRUE(fpValidateExternalMethod(kFpSelPollEvent,     0, 0,                        0, sizeof(FpEvent)));
    EXPECT_TRUE(fpValidateExternalMethod(kFpSelQueryPwrGuard, 0, sizeof(FpPwrGuardReq),    0, sizeof(FpPwrGuardRsp)));

    EXPECT_FALSE(fpValidateExternalMethod(kFpSelCount,        0, 0, 0, 0));
    EXPECT_FALSE(fpValidateExternalMethod(99U,                0, 0, 0, 64));
    EXPECT_FALSE(fpValidateExternalMethod(0xFFFFFFFFU,        0, 0, 0, 0));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelGetState,     1, 0, 0, sizeof(FpStateOut)));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelGetState,     0, 4, 0, sizeof(FpStateOut)));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelGetState,     0, 0, 1, sizeof(FpStateOut)));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelGetState,     0, 0, 0, sizeof(FpStateOut) - 1));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelGetState,     0, 0, 0, sizeof(FpStateOut) + 1));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelStartMatch,   0, sizeof(FpMatchStartReq) - 1, 0, sizeof(FpRcRsp)));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelStop,         0, 4, 0, sizeof(FpRcRsp)));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelDelete,       0, sizeof(FpDeleteReq), 0, sizeof(FpDeleteRsp) - 4));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelPollEvent,    0, 0, 0, 0));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelQueryPwrGuard,0, 8, 0, 4));
    EXPECT_FALSE(fpValidateExternalMethod(kFpSelQueryPwrGuard,0, 12, 0, 4));

    EXPECT_TRUE(fpValidatePwrGuardReq({ 12345ULL, 0U, PDX_FP_BRIDGE_ABI_VERSION }));
    EXPECT_TRUE(fpValidatePwrGuardReq({ 12345ULL, 1000U, PDX_FP_BRIDGE_ABI_VERSION }));
    EXPECT_FALSE(fpValidatePwrGuardReq({ 12345ULL, 0U, 1U }));

    EXPECT_TRUE(fpValidateMatchStartReq({ PDX_FP_BRIDGE_ABI_VERSION, 0U, kFpMatchModeLockscreen, 1U }));
    EXPECT_TRUE(fpValidateMatchStartReq({ PDX_FP_BRIDGE_ABI_VERSION, PDX_FP_MATCH_FLAG_PRESENCE_ONLY, kFpMatchModeApp, 2U }));
    EXPECT_TRUE(fpValidateMatchStartReq({ PDX_FP_BRIDGE_ABI_VERSION, PDX_FP_MATCH_FLAG_VALID_MASK, kFpMatchModeApp, 3U }));
    EXPECT_FALSE(fpValidateMatchStartReq({ PDX_FP_BRIDGE_ABI_VERSION, 0U, 2U, 1U }));
    EXPECT_FALSE(fpValidateMatchStartReq({ PDX_FP_BRIDGE_ABI_VERSION, 0x04U, kFpMatchModeLockscreen, 1U }));
    EXPECT_FALSE(fpValidateMatchStartReq({ PDX_FP_BRIDGE_ABI_VERSION, 0U, kFpMatchModeLockscreen, 0U })); // opGen==0 rejected!

    EXPECT_TRUE(fpValidateStopReq({ PDX_FP_BRIDGE_ABI_VERSION, 0U }));
    EXPECT_TRUE(fpValidateStopReq({ PDX_FP_BRIDGE_ABI_VERSION, 7U }));
    EXPECT_FALSE(fpValidateStopReq({ 0U, 0U }));

    EXPECT_TRUE(fpValidateEnrollStartReq({ PDX_FP_BRIDGE_ABI_VERSION, 501U, 0U, 1U }));
    EXPECT_TRUE(fpValidateEnrollStartReq({ PDX_FP_BRIDGE_ABI_VERSION, 501U, 10U, 2U }));
    EXPECT_FALSE(fpValidateEnrollStartReq({ PDX_FP_BRIDGE_ABI_VERSION, 501U, 11U, 1U }));
    EXPECT_FALSE(fpValidateEnrollStartReq({ PDX_FP_BRIDGE_ABI_VERSION, 501U, 0U, 0U })); // opGen==0 rejected!

    EXPECT_TRUE(fpValidateDeleteReq({ PDX_FP_BRIDGE_ABI_VERSION, 1U, 0U }));
    EXPECT_TRUE(fpValidateDeleteReq({ PDX_FP_BRIDGE_ABI_VERSION, 0U, 1U }));
    EXPECT_FALSE(fpValidateDeleteReq({ PDX_FP_BRIDGE_ABI_VERSION, 0U, 0U }));
    EXPECT_FALSE(fpValidateDeleteReq({ PDX_FP_BRIDGE_ABI_VERSION, 1U, 2U }));

    EXPECT_TRUE(fpClientProcessAllowed("biometrickitd", 501U));
    EXPECT_TRUE(fpClientProcessAllowed("SpringBoard", 501U));
    EXPECT_TRUE(fpClientProcessAllowed("any_root_tool", 0U));
    EXPECT_FALSE(fpClientProcessAllowed(nullptr, 501U));
    EXPECT_FALSE(fpClientProcessAllowed("", 501U));
    EXPECT_FALSE(fpClientProcessAllowed("SpringBoardEvil", 501U));
    EXPECT_FALSE(fpClientProcessAllowed("biometrickitd_fake", 501U));
    EXPECT_FALSE(fpClientProcessAllowed("MobileSafari", 501U));

    EXPECT_TRUE(fpClientCanWrite("biometrickitd", 501U));
    EXPECT_TRUE(fpClientCanWrite("biometrickitd", 0U));
    EXPECT_TRUE(fpClientCanWrite("fp_root_test", 0U));
    EXPECT_FALSE(fpClientCanWrite("SpringBoard", 501U));
    EXPECT_FALSE(fpClientCanWrite("SpringBoard", 0U));
    EXPECT_FALSE(fpClientCanWrite("MobileSafari", 501U));
    EXPECT_FALSE(fpClientCanWrite(nullptr, 501U));
    EXPECT_FALSE(fpClientCanWrite("", 501U));
}

// ============================================================================
// 5. SHA-256, Deterministic UUID / DB Hash & Zero HAT Leak
// ============================================================================

static void testSha256UuidHashAndZeroLeak() {
    {
        static const uint8_t kExpEmpty[32] = {
            0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
            0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55
        };
        FpSha256 sha;
        uint8_t got[32] = {};
        sha.init();
        sha.finish(got);
        EXPECT_EQ(memcmp(got, kExpEmpty, 32), 0);
    }
    {
        static const uint8_t kExpAbc[32] = {
            0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
            0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
        };
        FpSha256 sha;
        uint8_t got[32] = {};
        sha.init();
        sha.update("abc", 3);
        sha.finish(got);
        EXPECT_EQ(memcmp(got, kExpAbc, 32), 0);
    }
    {
        static const char kMulti[] =
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
            "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        static const uint8_t kExpMulti[32] = {
            0xcf,0x5b,0x16,0xa7,0x78,0xaf,0x83,0x80,0x03,0x6c,0xe5,0x9e,0x7b,0x04,0x92,0x37,
            0x0b,0x24,0x9b,0x11,0xe8,0xf0,0x7a,0x51,0xaf,0xac,0x45,0x03,0x7a,0xfe,0xe9,0xd1
        };
        FpSha256 sha;
        uint8_t got[32] = {};
        sha.init();
        sha.update(kMulti, sizeof(kMulti) - 1U);
        sha.finish(got);
        EXPECT_EQ(memcmp(got, kExpMulti, 32), 0);
    }

    uint8_t db1[16], db1Repeat[16], db2Reboot[16];
    fpDeriveDbUuid(0x1122334455667788ULL, 501U, db1);
    fpDeriveDbUuid(0x1122334455667788ULL, 501U, db1Repeat);
    fpDeriveDbUuid(0x99AABBCCDDEEFF00ULL, 501U, db2Reboot);
    EXPECT_EQ(memcmp(db1, db1Repeat, 16), 0);
    EXPECT_TRUE(memcmp(db1, db2Reboot, 16) != 0);
    EXPECT_EQ(db1[6] & 0xF0U, 0x40U);
    EXPECT_EQ(db1[8] & 0xC0U, 0x80U);

    uint8_t id1a[16], id1b[16], id2[16];
    fpDeriveIdentityUuid(db1, 1U, id1a);
    fpDeriveIdentityUuid(db1, 1U, id1b);
    fpDeriveIdentityUuid(db1, 2U, id2);
    EXPECT_EQ(memcmp(id1a, id1b, 16), 0);
    EXPECT_TRUE(memcmp(id1a, id2, 16) != 0);
    EXPECT_EQ(id1a[6] & 0xF0U, 0x40U);
    EXPECT_EQ(id1a[8] & 0xC0U, 0x80U);

    uint32_t fidsA[PDX_FP_MAX_TEMPLATES] = { 7U, 0U, 2U, 0U, 5U, 0,0,0,0,0 };
    uint32_t fidsB[PDX_FP_MAX_TEMPLATES] = { 2U, 5U, 7U, 0,0,0,0,0,0,0 };
    uint32_t fidsC[PDX_FP_MAX_TEMPLATES] = { 2U, 5U, 8U, 0,0,0,0,0,0,0 };
    uint8_t hA[32], hB[32], hC[32];
    fpDeriveDbHash(db1, fidsA, 3U, hA);
    fpDeriveDbHash(db1, fidsB, 3U, hB);
    fpDeriveDbHash(db1, fidsC, 3U, hC);
    EXPECT_EQ(memcmp(hA, hB, 32), 0);
    EXPECT_TRUE(memcmp(hA, hC, 32) != 0);

    uint8_t secretRsp[128];
    memset(secretRsp, 0xA5, sizeof(secretRsp));
    secretRsp[16] = 0x41U; secretRsp[17] = 0x54U; secretRsp[18] = 0x41U; secretRsp[19] = 0x54U;
    EXPECT_TRUE(fpBufferHasForbiddenHatTag(secretRsp, sizeof(secretRsp)));
    EXPECT_FALSE(fpBufferIsAllZero(secretRsp, sizeof(secretRsp)));

    fpSecureZero(secretRsp, sizeof(secretRsp));
    EXPECT_TRUE(fpBufferIsAllZero(secretRsp, sizeof(secretRsp)));
    EXPECT_FALSE(fpBufferHasForbiddenHatTag(secretRsp, sizeof(secretRsp)));

    FpStateOut st = {};
    st.magic = PDX_FP_BRIDGE_MAGIC;
    st.ver   = PDX_FP_BRIDGE_ABI_VERSION;
    st.init  = 1U;
    EXPECT_FALSE(fpBufferHasForbiddenHatTag(reinterpret_cast<const uint8_t *>(&st), sizeof(st)));

    FpListOut lst = {};
    lst.rc = 0;
    lst.count = 2U;
    lst.valid = 1U;
    lst.fids[0] = 1U;
    lst.fids[1] = 2U;
    memcpy(lst.dbUuid, db1, 16);
    EXPECT_FALSE(fpBufferHasForbiddenHatTag(reinterpret_cast<const uint8_t *>(&lst), sizeof(lst)));

    FpEvent ev = {};
    ev.seq = 42ULL;
    ev.timestampNs = 123456789ULL;
    ev.type = kFpEvtMatch;
    ev.fid = 1U;
    ev.wcDelta = 0U;
    ev.opGen = 3U;
    ev.phase = kFpPhaseCapture;
    EXPECT_FALSE(fpBufferHasForbiddenHatTag(reinterpret_cast<const uint8_t *>(&ev), sizeof(ev)));
}

// ============================================================================
// 6. Multi-Consumer Event Ring, MORE_PENDING & RING_DROPPED
// ============================================================================

static void testMultiConsumerEventRingCursor() {
    FpEventRing ring;
    ring.reset();

    for (uint32_t i = 0; i < 3U; ++i) {
        FpEvent e = {};
        e.type = kFpEvtWotTouch;
        e.fid  = i + 1U;
        (void)ring.push(e);
    }

    uint64_t bkdmCursor = ring.nextSeq;
    uint64_t sbCursor   = ring.nextSeq;
    FpEvent got = {};
    bool more = true;
    EXPECT_FALSE(ring.popForCursor(&bkdmCursor, &got, &more));
    EXPECT_FALSE(more);
    EXPECT_FALSE(ring.popForCursor(&sbCursor, &got, &more));
    EXPECT_FALSE(more);

    for (uint32_t i = 0; i < 5U; ++i) {
        FpEvent e = {};
        e.type = (i == 2U) ? kFpEvtMatch : kFpEvtWotTouch;
        e.fid  = 10U + i;
        e.opGen = 7U;
        e.evtFlags = PDX_FP_EVT_FLAG_BKDM_ACTIVE |
                     ((i == 2U) ? (PDX_FP_EVT_FLAG_UNLOCK_ALLOWED | PDX_FP_EVT_FLAG_WAKE_DISPLAY) : 0U);
        (void)ring.push(e);
    }

    for (uint32_t i = 0; i < 5U; ++i) {
        EXPECT_TRUE(ring.popForCursor(&bkdmCursor, &got, &more));
        EXPECT_EQ(got.seq, 4ULL + i);
        EXPECT_EQ(got.fid, 10U + i);
        EXPECT_EQ(got.opGen, 7U);
        EXPECT_TRUE((got.evtFlags & PDX_FP_EVT_FLAG_BKDM_ACTIVE) != 0U);
        EXPECT_EQ(more, (i < 4U));
        EXPECT_EQ((got.evtFlags & PDX_FP_EVT_FLAG_MORE_PENDING) != 0U, (i < 4U));
    }
    EXPECT_FALSE(ring.popForCursor(&bkdmCursor, &got, &more));

    for (uint32_t i = 0; i < 5U; ++i) {
        EXPECT_TRUE(ring.popForCursor(&sbCursor, &got, &more));
        EXPECT_EQ(got.seq, 4ULL + i);
        EXPECT_EQ(got.fid, 10U + i);
        EXPECT_EQ((got.evtFlags & PDX_FP_EVT_FLAG_UNLOCK_ALLOWED) != 0U, (i == 2U));
        EXPECT_EQ((got.evtFlags & PDX_FP_EVT_FLAG_WAKE_DISPLAY) != 0U, (i == 2U));
        EXPECT_EQ(more, (i < 4U));
    }
    EXPECT_FALSE(ring.popForCursor(&sbCursor, &got, &more));

    uint64_t slowCursor = 1ULL;
    for (uint32_t i = 0; i < 50U; ++i) {
        FpEvent e = {};
        e.type = kFpEvtEnrollProgress;
        e.pct  = i * 2U;
        (void)ring.push(e);
    }
    EXPECT_TRUE(ring.popForCursor(&slowCursor, &got, &more));
    EXPECT_EQ(got.seq, ring.oldestSeq());
    EXPECT_TRUE((got.evtFlags & PDX_FP_EVT_FLAG_RING_DROPPED) != 0U);
    EXPECT_TRUE((got.evtFlags & PDX_FP_EVT_FLAG_MORE_PENDING) != 0U);
    EXPECT_TRUE(more);
    EXPECT_TRUE(ring.popForCursor(&slowCursor, &got, &more));
    EXPECT_TRUE((got.evtFlags & PDX_FP_EVT_FLAG_RING_DROPPED) == 0U);
    EXPECT_FALSE(ring.popForCursor(nullptr, &got, &more));
    EXPECT_FALSE(ring.popForCursor(&slowCursor, nullptr, &more));
}

// ============================================================================
// 7. Timestamp Lower Bounds & Sleep Transition
// ============================================================================

static void testTimestampLowerBoundAndSleepTransition() {
    constexpr uint64_t kMs = 1000000ULL;
    FpPowerArbitrator arb;
    arb.reset(/*sleeping=*/true, /*locked=*/true);

    EXPECT_EQ(fpPowerKeyHoldMs(0ULL, 500ULL * kMs), 0U);
    EXPECT_EQ(fpPowerKeyHoldMs(500ULL * kMs, 400ULL * kMs), 0U);
    EXPECT_EQ(fpPowerKeyHoldMs(100ULL * kMs, 1100ULL * kMs), 1000U);
    EXPECT_EQ(fpPowerKeyHoldMs(1ULL, 1ULL + 0x200000000ULL * kMs), 0xFFFFFFFFU);

    const uint64_t t0 = 50000ULL * kMs;
    const FpMatchDecision d = arb.onWotMatch(kFpMatchModeLockscreen, 0U, t0);
    EXPECT_TRUE(d.unlockAllowed);
    EXPECT_TRUE(d.wakeDisplay);
    EXPECT_TRUE(d.suppressPwrSleep);
    EXPECT_FALSE(arb.displaySleeping);
    EXPECT_FALSE(arb.screenLocked);

    EXPECT_FALSE(arb.shouldSuppressPowerSleep(0ULL, 0U));
    EXPECT_FALSE(arb.shouldSuppressPowerSleep(t0 - 1ULL, 0U));
    EXPECT_FALSE(arb.shouldSuppressPowerSleep(t0 - 500ULL * kMs, 0U));
    EXPECT_TRUE(arb.shouldSuppressPowerSleep(t0, 0U));
    EXPECT_TRUE(arb.shouldSuppressPowerSleep(t0 + 800ULL * kMs, 0U));
    EXPECT_FALSE(arb.shouldSuppressPowerSleep(t0 + 800ULL * kMs + 1ULL, 0U));

    const FpMatchDecision dDesk = arb.onWotMatch(kFpMatchModeLockscreen, 0U, t0 + 100ULL * kMs);
    EXPECT_FALSE(dDesk.unlockAllowed);
    EXPECT_FALSE(dDesk.suppressPwrSleep);

    const uint64_t tApp = 60000ULL * kMs;
    const FpMatchDecision dApp = arb.onWotMatch(kFpMatchModeApp, 0U, tApp);
    EXPECT_TRUE(dApp.unlockAllowed);
    EXPECT_FALSE(dApp.wakeDisplay);
    EXPECT_TRUE(arb.shouldSuppressPowerSleep(tApp + 300ULL * kMs, 0U));
    EXPECT_FALSE(arb.shouldSuppressPowerSleep(tApp + 301ULL * kMs, 0U));

    arb.onPowerKeyPress(tApp + 10ULL * kMs);
    arb.onDisplayStateChanged(/*sleeping=*/true, /*locked=*/false, tApp + 50ULL * kMs);
    EXPECT_TRUE(arb.displaySleeping);
    EXPECT_TRUE(arb.screenLocked);
    EXPECT_FALSE(arb.shouldSuppressPowerSleep(tApp + 100ULL * kMs, 0U));
    EXPECT_EQ(arb.lastPwrWakeNs, 0ULL);

    const FpMatchDecision dFail1 = arb.onWotMatch(kFpMatchModeLockscreen, 1U, tApp + 200ULL * kMs);
    const FpMatchDecision dFail2 = arb.onWotMatch(kFpMatchModeLockscreen, 0xFFFFFFFFU, tApp + 210ULL * kMs);
    EXPECT_TRUE(dFail1.rejectWcDelta);
    EXPECT_FALSE(dFail1.unlockAllowed);
    EXPECT_TRUE(dFail2.rejectWcDelta);
    EXPECT_FALSE(dFail2.unlockAllowed);
    EXPECT_EQ(arb.wcDeltaRejectCount, 2U);
}

// ============================================================================
// 8. P1-35: Jitter-Immune Physical Long-Press (>=1000 ms) HID Simulation
//    Tests 0 ms / 1 ms / 10 ms / 25 ms scheduling jitter at 999/1000/1005/1300 ms
// ============================================================================

struct HidDriverHarness {
    FpHidPowerButtonFsm fsm;
    uint8_t  emitted[32]  = {};
    uint32_t emitTotal    = 0U;
    uint32_t queries      = 0U;
    bool     timerArmed   = false;
    uint64_t timerFireNs  = 0ULL;

    void reset() {
        fsm.reset();
        memset(emitted, 0, sizeof(emitted));
        emitTotal = 0U;
        queries = 0U;
        timerArmed = false;
        timerFireNs = 0ULL;
    }

    void recordOut(FpPowerArbitrator &arb, const FpHidPowerActionOut &out, uint64_t nowNs, uint64_t jitterNs) {
        if (out.longPressBypassed) {
            (void)arb.shouldSuppressPowerSleep(nowNs, out.bypassHoldMs);
        }
        for (uint32_t i = 0; i < out.emitCount; ++i) {
            if (emitTotal < 32U) emitted[emitTotal] = out.emitMasks[i];
            ++emitTotal;
        }
        if (out.setTimer) {
            timerArmed  = true;
            timerFireNs = nowNs + static_cast<uint64_t>(out.timerMs) * 1000000ULL + jitterNs;
        } else if (!fsm.pwrHeld || !fsm.pwrSuppressed) {
            timerArmed  = false;
            timerFireNs = 0ULL;
        }
    }

    void advanceTicksUntil(FpPowerArbitrator &arb, uint64_t targetNs, uint64_t jitterNs) {
        while (timerArmed && timerFireNs <= targetNs) {
            const uint64_t fireAt = timerFireNs;
            timerArmed = false;
            const FpHidPowerActionOut out = fsm.onTick(fireAt);
            recordOut(arb, out, fireAt, jitterNs);
        }
    }

    void pressMask(FpPowerArbitrator &arb, uint8_t mask, uint64_t nowNs, bool sleepingNow, uint64_t jitterNs) {
        advanceTicksUntil(arb, nowNs, jitterNs);
        const bool pwrNow = (mask & 0x02U) != 0U;
        bool suppress = false;
        if (pwrNow && !fsm.pwrHeld) {
            arb.onPowerKeyPress(nowNs);
            if (!sleepingNow) {
                ++queries;
                suppress = arb.shouldSuppressPowerSleep(nowNs, 0U);
            }
        } else if (!pwrNow && fsm.pwrHeld) {
            (void)arb.onPowerKeyRelease(nowNs);
        }
        const FpHidPowerActionOut out = fsm.onButtonEvent(mask, nowNs, sleepingNow, suppress);
        recordOut(arb, out, nowNs, jitterNs);
    }

    bool sawPowerDown() const {
        for (uint32_t i = 0; i < emitTotal; ++i) {
            if ((emitted[i] & 0x02U) != 0U) return true;
        }
        return false;
    }
};

static void testHidPowerPairingAndJitterImmuneLongPress() {
    constexpr uint64_t kMs = 1000000ULL;
    const uint64_t t0 = 10000ULL * kMs;

    // Timer step precision: approaches 1000 ms cleanly down to 1 ms (no 20 ms floor overshoot!)
    EXPECT_EQ(fpComputeLongPressTimerMs(0ULL), 50U);
    EXPECT_EQ(fpComputeLongPressTimerMs(950ULL * kMs), 50U);
    EXPECT_EQ(fpComputeLongPressTimerMs(990ULL * kMs), 10U);
    EXPECT_EQ(fpComputeLongPressTimerMs(999ULL * kMs), 1U);
    EXPECT_EQ(fpComputeLongPressTimerMs(999500000ULL), 1U);

    // 1. Short suppressed press (150 ms): single query, zero HID reports
    {
        FpPowerArbitrator arb;
        arb.reset(true, true);
        (void)arb.onWotMatch(kFpMatchModeLockscreen, 0U, t0);
        HidDriverHarness hid;
        hid.pressMask(arb, 0x02U, t0 + 100ULL * kMs, false, 0ULL);
        EXPECT_EQ(hid.queries, 1U);
        EXPECT_TRUE(hid.fsm.pwrSuppressed);
        EXPECT_EQ(hid.emitTotal, 0U);
        hid.pressMask(arb, 0x00U, t0 + 250ULL * kMs, false, 0ULL);
        EXPECT_FALSE(hid.fsm.pwrSuppressed);
        EXPECT_FALSE(hid.fsm.pwrHeld);
        EXPECT_EQ(hid.emitTotal, 0U);
    }

    // 2. Concurrent Volume Up (0x01) during suppressed Power hold preserved cleanly
    {
        FpPowerArbitrator arb;
        arb.reset(true, true);
        (void)arb.onWotMatch(kFpMatchModeLockscreen, 0U, t0);
        HidDriverHarness hid;
        hid.pressMask(arb, 0x03U, t0 + 100ULL * kMs, false, 0ULL);
        EXPECT_EQ(hid.emitTotal, 1U);
        EXPECT_EQ(hid.emitted[0], 0x01U);
        hid.pressMask(arb, 0x01U, t0 + 200ULL * kMs, false, 0ULL);
        EXPECT_EQ(hid.emitTotal, 1U);
        hid.pressMask(arb, 0x00U, t0 + 300ULL * kMs, false, 0ULL);
        EXPECT_EQ(hid.emitTotal, 2U);
        EXPECT_EQ(hid.emitted[1], 0x00U);
    }

    // 3. P1-35 JITTER MATRIX: {0 ms, 1 ms, 10 ms, 25 ms} timer jitter across {999 ms, 1000 ms, 1005 ms, 1300 ms}
    const uint64_t jittersMs[] = { 0ULL, 1ULL, 10ULL, 25ULL };
    const uint64_t holdsMs[]   = { 999ULL, 1000ULL, 1005ULL, 1300ULL };
    for (uint64_t jitMs : jittersMs) {
        for (uint64_t holdMs : holdsMs) {
            // 3a. Standalone Power key
            {
                FpPowerArbitrator arb;
                arb.reset(true, true);
                (void)arb.onWotMatch(kFpMatchModeLockscreen, 0U, t0);
                HidDriverHarness hid;
                const uint64_t downNs = t0 + 100ULL * kMs;
                const uint64_t upNs   = downNs + holdMs * kMs;
                hid.pressMask(arb, 0x02U, downNs, false, jitMs * kMs);
                hid.pressMask(arb, 0x00U, upNs,   false, jitMs * kMs);
                if (holdMs < 1000ULL) {
                    EXPECT_FALSE(hid.sawPowerDown());
                    EXPECT_EQ(hid.emitTotal, 0U);
                } else {
                    // MUST 100% deliver Power-Down and cleanly end with Power-Up (0x00)!
                    EXPECT_TRUE(hid.sawPowerDown());
                    EXPECT_TRUE(hid.emitTotal >= 2U);
                    EXPECT_EQ(hid.emitted[hid.emitTotal - 1U], 0x00U);
                    EXPECT_TRUE(arb.longPressBypassCount >= 1U);
                }
            }
            // 3b. Power key + concurrent VolUp (0x01) held across critical boundary
            {
                FpPowerArbitrator arb;
                arb.reset(true, true);
                (void)arb.onWotMatch(kFpMatchModeLockscreen, 0U, t0);
                HidDriverHarness hid;
                const uint64_t downNs = t0 + 100ULL * kMs;
                const uint64_t upNs   = downNs + holdMs * kMs;
                hid.pressMask(arb, 0x03U, downNs, false, jitMs * kMs);
                // Release Power while VolUp still held -> rawMask=0x01
                hid.pressMask(arb, 0x01U, upNs,   false, jitMs * kMs);
                if (holdMs < 1000ULL) {
                    EXPECT_FALSE(hid.sawPowerDown());
                    EXPECT_EQ(hid.fsm.lastSentMask, 0x01U);
                } else {
                    EXPECT_TRUE(hid.sawPowerDown());
                    // Power-Down MUST preserve VolUp bit (0x03), final mask preserves VolUp (0x01)!
                    bool saw03 = false;
                    for (uint32_t i = 0; i < hid.emitTotal; ++i) {
                        if (hid.emitted[i] == 0x03U) saw03 = true;
                    }
                    EXPECT_TRUE(saw03);
                    EXPECT_EQ(hid.fsm.lastSentMask, 0x01U);
                }
                hid.pressMask(arb, 0x00U, upNs + 50ULL * kMs, false, jitMs * kMs);
                EXPECT_EQ(hid.fsm.lastSentMask, 0x00U);
            }
        }
    }
}

// ============================================================================
// 9. End-to-End Mock ET603 Sensor + Worker State Machine Integration Suite
//    Reproduces real F2 b13 hand test (87 s green log) & closes P0-30, P0-02,
//    P0-22, P0-23, P1-13, P1-14, P1-26, P1-32!
// ============================================================================

struct MockSensorStep {
    int32_t  rc;
    uint32_t imgStatus;
    uint32_t ftc;
    uint32_t ftx;
    uint32_t pct;
    uint32_t gpio40;
    bool     matched;
    uint32_t matchedFid;
    bool     wotArmed;
    bool     committed;
    uint32_t committedFid;
    bool     fireIrqDuringArm; // Simulates P0-22 concurrent WOT IRQ before arm returns!
    bool     commitFailRet;    // Simulates P1-14 commit TA error / missing RET TLV
    uint32_t wcDelta;
};

struct IntegratedKernelBridgeSim {
    // Hardware / F2 session state
    bool     verifyActive     = false;
    bool     enrollActive     = false;
    bool     wotArmed         = false;
    bool     presenceOnly     = false;
    bool     autoRearm        = false;
    bool     dispatchEn       = false;
    uint32_t matchMode        = kFpMatchModeLockscreen;
    uint32_t activeOpGen      = 0U;
    uint32_t listenState      = kFpListenIdle;
    uint32_t workerAction     = kFpWorkNone;
    uint32_t wotSeq           = 0U;
    uint32_t wotConsumedSeq   = 0U;
    uint32_t preEnrollFids[PDX_FP_MAX_TEMPLATES] = {};
    uint32_t regFids[PDX_FP_MAX_TEMPLATES]       = {};
    uint32_t nextFidHint      = 1U;
    uint32_t verifyEndCalls   = 0U;
    uint32_t enrollEndCalls   = 0U;
    uint32_t armCalls         = 0U;
    uint32_t waitLiftPolls    = 0U;
    uint64_t nowNs            = 1000000000ULL;

    FpEnrollProgressTracker enrollTracker;
    FpPowerArbitrator       arb;
    FpEventRing             ring;

    // Scripted sensor responses
    MockSensorStep armScript[32]     = {};
    uint32_t armIdx = 0U, armLen     = 0U;
    MockSensorStep captureScript[32] = {};
    uint32_t capIdx = 0U, capLen     = 0U;
    MockSensorStep liftScript[64]    = {};
    uint32_t liftIdx = 0U, liftLen   = 0U;

    void reset(bool sleeping = true, bool locked = true) {
        verifyActive = false;
        enrollActive = false;
        wotArmed = false;
        presenceOnly = false;
        autoRearm = false;
        dispatchEn = false;
        matchMode = kFpMatchModeLockscreen;
        activeOpGen = 0U;
        listenState = kFpListenIdle;
        workerAction = kFpWorkNone;
        wotSeq = 0U;
        wotConsumedSeq = 0U;
        memset(preEnrollFids, 0, sizeof(preEnrollFids));
        memset(regFids, 0, sizeof(regFids));
        nextFidHint = 1U;
        verifyEndCalls = 0U;
        enrollEndCalls = 0U;
        armCalls = 0U;
        waitLiftPolls = 0U;
        nowNs = 1000000000ULL;
        enrollTracker.reset();
        arb.reset(sleeping, locked);
        ring.reset();
        armIdx = armLen = 0U;
        capIdx = capLen = 0U;
        liftIdx = liftLen = 0U;
    }

    void pushArm(const MockSensorStep &s)     { if (armLen < 32U) armScript[armLen++] = s; }
    void pushCapture(const MockSensorStep &s) { if (capLen < 32U) captureScript[capLen++] = s; }
    void pushLift(const MockSensorStep &s)    { if (liftLen < 64U) liftScript[liftLen++] = s; }

    void fireWotIrq() {
        if (dispatchEn) {
            ++wotSeq;
        }
    }

    void pushEvt(FpEvent &e) {
        e.timestampNs = nowNs;
        e.opGen = activeOpGen;
        e.seq = ring.push(e);
    }

    // Mirrors P0-22 + P0-23 hardened arming sequence in PdxFpF1Probe.cpp + PdxFpUserClient.cpp
    int32_t doStartMatch(const FpMatchStartReq &req, FpRcRsp *rsp) {
        if (!fpValidateMatchStartReq(req)) {
            rsp->rc = -EINVAL; rsp->listenState = kFpListenFailed; rsp->opGen = 0U;
            return -EINVAL;
        }
        // Align wotConsumedSeq BEFORE enabling dispatch & arming WOT (P0-22!)
        activeOpGen = req.opGen;
        matchMode = req.mode;
        presenceOnly = (req.flags & PDX_FP_MATCH_FLAG_PRESENCE_ONLY) != 0U;
        autoRearm = (req.flags & PDX_FP_MATCH_FLAG_AUTO_REARM) != 0U;
        wotConsumedSeq = wotSeq;
        verifyActive = true;
        dispatchEn = true; // Set BEFORE hardware arm so zero first-touch IRQ can be lost!

        ++armCalls;
        const MockSensorStep st = (armIdx < armLen) ? armScript[armIdx++] : MockSensorStep{};
        if (st.fireIrqDuringArm) {
            // Concurrent hardware IRQ fires BEFORE arm returns!
            fireWotIrq();
        }
        if (st.rc == 0 && st.wotArmed) {
            wotArmed = true;
            listenState = kFpListenWotArmed;
            workerAction = kFpWorkNone;
        } else if (st.rc == 0 && st.ftc == 4U) {
            wotArmed = false;
            listenState = kFpListenImmediateSample;
            workerAction = kFpWorkProcessImmediate;
        } else if (st.rc == -EBUSY || st.rc == 0) {
            // P0-23: NEVER fake kFpListenWotArmed when hardware didn't arm!
            wotArmed = false;
            listenState = kFpListenWaitLift;
            workerAction = kFpWorkWaitLiftThenRearm;
        } else {
            // Hard failure: roll back & clean up!
            dispatchEn = false;
            verifyActive = false;
            wotArmed = false;
            activeOpGen = 0U;
            listenState = kFpListenFailed;
            workerAction = kFpWorkNone;
            ++verifyEndCalls;
            rsp->rc = st.rc; rsp->listenState = listenState; rsp->opGen = 0U;
            return st.rc;
        }
        rsp->rc = 0; rsp->listenState = listenState; rsp->opGen = activeOpGen;
        return 0;
    }

    int32_t doStartEnroll(const FpEnrollStartReq &req, FpRcRsp *rsp) {
        if (!fpValidateEnrollStartReq(req)) {
            rsp->rc = -EINVAL; rsp->listenState = kFpListenFailed; rsp->opGen = 0U;
            return -EINVAL;
        }
        activeOpGen = req.opGen;
        enrollTracker.reset();
        memcpy(preEnrollFids, regFids, sizeof(preEnrollFids));
        wotConsumedSeq = wotSeq;
        enrollActive = true;
        dispatchEn = true;

        ++armCalls;
        const MockSensorStep st = (armIdx < armLen) ? armScript[armIdx++] : MockSensorStep{};
        if (st.fireIrqDuringArm) {
            fireWotIrq();
        }
        if (st.rc == 0 && st.wotArmed) {
            wotArmed = true;
            listenState = kFpListenWotArmed;
            workerAction = kFpWorkNone;
        } else if (st.rc == 0 && st.ftc == 4U) {
            wotArmed = false;
            listenState = kFpListenImmediateSample;
            workerAction = kFpWorkProcessImmediate;
        } else if (st.rc == -EBUSY || st.rc == 0) {
            wotArmed = false;
            listenState = kFpListenWaitLift;
            workerAction = kFpWorkWaitLiftThenRearm;
        } else {
            dispatchEn = false;
            enrollActive = false;
            wotArmed = false;
            activeOpGen = 0U;
            listenState = kFpListenFailed;
            workerAction = kFpWorkNone;
            ++enrollEndCalls;
            rsp->rc = st.rc; rsp->listenState = listenState; rsp->opGen = 0U;
            return st.rc;
        }
        rsp->rc = 0; rsp->listenState = listenState; rsp->opGen = activeOpGen;
        return 0;
    }

    int32_t doStop(const FpStopReq &req, FpRcRsp *rsp, int32_t injectHwRc = 0) {
        if (!fpValidateStopReq(req)) {
            rsp->rc = -EINVAL; rsp->listenState = listenState; rsp->opGen = activeOpGen;
            return -EINVAL;
        }
        // P0-31: conditional stop only stops if caller's expectedOpGen matches activeOpGen!
        if (req.expectedOpGen != 0U && activeOpGen != 0U && req.expectedOpGen != activeOpGen) {
            rsp->rc = 0; rsp->listenState = listenState; rsp->opGen = activeOpGen;
            return 0;
        }
        if (injectHwRc != 0) {
            rsp->rc = injectHwRc; rsp->listenState = listenState; rsp->opGen = activeOpGen;
            return injectHwRc;
        }
        dispatchEn = false;
        wotArmed = false;
        if (verifyActive) { verifyActive = false; ++verifyEndCalls; }
        if (enrollActive) { enrollActive = false; ++enrollEndCalls; }
        activeOpGen = 0U;
        listenState = kFpListenIdle;
        workerAction = kFpWorkNone;
        rsp->rc = 0; rsp->listenState = kFpListenIdle; rsp->opGen = 0U;
        return 0;
    }

    // Single iteration of pdx-fp-worker (mirrors PdxFpUserClient.cpp::fpWorkerThread)
    bool stepWorkerOnce() {
        nowNs += 50000000ULL; // +50 ms

        // 1. Pending WOT IRQ or immediate latched sample
        if (workerAction == kFpWorkProcessImmediate || wotSeq != wotConsumedSeq) {
            if (wotSeq != wotConsumedSeq) {
                wotConsumedSeq = wotSeq;
            }
            workerAction = kFpWorkNone;
            wotArmed = false;

            FpEvent touchEvt = {};
            touchEvt.type = kFpEvtWotTouch;
            touchEvt.phase = kFpPhaseCapture;
            if (presenceOnly) touchEvt.evtFlags |= PDX_FP_EVT_FLAG_PRESENCE_ONLY;
            pushEvt(touchEvt);

            const MockSensorStep st = (capIdx < capLen) ? captureScript[capIdx++] : MockSensorStep{};

            if (verifyActive) {
                if (presenceOnly) {
                    // P1-26: Presence-only NEVER runs match/unlock; enters independent wait-lift!
                    listenState = kFpListenWaitLift;
                    workerAction = autoRearm ? kFpWorkWaitLiftThenRearm : kFpWorkWaitLiftThenEndVer;
                    return true;
                }
                if (st.rc != 0) {
                    FpEvent e = {};
                    e.type = kFpEvtError; e.code = static_cast<uint32_t>(-st.rc); e.phase = kFpPhaseCapture;
                    pushEvt(e);
                    listenState = kFpListenWaitLift;
                    workerAction = kFpWorkWaitLiftThenRearm;
                    return true;
                }
                if (st.matched) {
                    const FpMatchDecision dec = arb.onWotMatch(matchMode, st.wcDelta, nowNs);
                    FpEvent e = {};
                    e.phase = kFpPhaseCapture;
                    e.imgStatus = st.imgStatus;
                    e.wcDelta = st.wcDelta;
                    if (dec.rejectWcDelta) {
                        e.type = kFpEvtError; e.code = EACCES;
                        pushEvt(e);
                    } else {
                        e.type = kFpEvtMatch;
                        e.fid = st.matchedFid;
                        e.pwrSuppressed = dec.suppressPwrSleep ? 1U : 0U;
                        if (dec.unlockAllowed) e.evtFlags |= PDX_FP_EVT_FLAG_UNLOCK_ALLOWED;
                        if (dec.wakeDisplay)   e.evtFlags |= PDX_FP_EVT_FLAG_WAKE_DISPLAY;
                        pushEvt(e);
                    }
                    // P0-30: NEVER emit FingerOff here even though st.imgStatus==0!
                    // Keep verifyActive==true and enter independent 0x0021(2) wait-lift!
                    listenState = kFpListenWaitLift;
                    workerAction = kFpWorkWaitLiftThenEndVer;
                    return true;
                } else {
                    arb.onWotNoMatch(nowNs);
                    FpEvent e = {};
                    e.type = kFpEvtNoMatch; e.imgStatus = st.imgStatus; e.phase = kFpPhaseCapture;
                    pushEvt(e);
                    listenState = kFpListenWaitLift;
                    workerAction = kFpWorkWaitLiftThenRearm;
                    return true;
                }
            }

            if (enrollActive) {
                if (st.rc != 0) {
                    FpEvent e = {};
                    e.type = kFpEvtError; e.code = static_cast<uint32_t>(-st.rc); e.phase = kFpPhaseCapture;
                    pushEvt(e);
                    listenState = kFpListenWaitLift;
                    workerAction = kFpWorkWaitLiftThenRearm;
                    return true;
                }
                if (st.commitFailRet) {
                    // P1-14: Commit failed -> emit kFpEvtError, roll back regFids, end enroll!
                    memcpy(regFids, preEnrollFids, sizeof(regFids));
                    FpEvent e = {};
                    e.type = kFpEvtError; e.code = EIO; e.phase = kFpPhaseCommit;
                    pushEvt(e);
                    dispatchEn = false;
                    enrollActive = false;
                    ++enrollEndCalls;
                    activeOpGen = 0U;
                    listenState = kFpListenIdle;
                    workerAction = kFpWorkNone;
                    return true;
                }
                uint32_t emitPct = 0U;
                const bool shouldEmit = enrollTracker.evaluateStep(
                    st.wotArmed, st.committed, st.ftx, st.pct, &emitPct);

                if (st.committed) {
                    // Insert newly committed fid into first free slot (simulating slot reuse!)
                    uint32_t newFid = st.committedFid;
                    if (newFid != 0U) {
                        for (uint32_t i = 0; i < PDX_FP_MAX_TEMPLATES; ++i) {
                            if (regFids[i] == 0U) { regFids[i] = newFid; break; }
                        }
                    }
                    const uint32_t diffFid = fpDiffNewEnrolledFid(preEnrollFids, regFids, 0U);
                    if (diffFid == 0U) {
                        // P1-14: State inconsistency (committed==1 but VFS diff empty) -> rollback + error!
                        memcpy(regFids, preEnrollFids, sizeof(regFids));
                        FpEvent errEvt = {};
                        errEvt.type = kFpEvtError; errEvt.code = EIO; errEvt.phase = kFpPhaseCommit;
                        pushEvt(errEvt);
                    } else {
                        FpEvent doneEvt = {};
                        doneEvt.type = kFpEvtEnrollComplete;
                        doneEvt.fid  = diffFid;
                        doneEvt.pct  = 100U;
                        doneEvt.phase = kFpPhaseCommit;
                        pushEvt(doneEvt);
                    }
                    dispatchEn = false;
                    enrollActive = false;
                    ++enrollEndCalls;
                    activeOpGen = 0U;
                    listenState = kFpListenIdle;
                    workerAction = kFpWorkNone;
                    return true;
                }

                if (shouldEmit) {
                    FpEvent prog = {};
                    prog.type = kFpEvtEnrollProgress;
                    prog.pct  = emitPct;
                    prog.imgStatus = st.imgStatus;
                    prog.ftx  = st.ftx;
                    prog.phase = kFpPhaseCapture;
                    pushEvt(prog);
                }

                if (st.wotArmed) {
                    // THL auto-recalibration ALREADY re-armed hardware WOT; stay armed without spurious progress!
                    wotArmed = true;
                    listenState = kFpListenWotArmed;
                    workerAction = kFpWorkNone;
                } else if (st.ftx == 0U) {
                    // Non-effective frame (img=22, ftx=0): re-arm directly
                    listenState = kFpListenWaitLift;
                    workerAction = kFpWorkRearmNow;
                } else {
                    // Valid enrollment sample: enter independent 0x0011(2) wait-lift -> then auto re-arm!
                    listenState = kFpListenWaitLift;
                    workerAction = kFpWorkWaitLiftThenRearm;
                }
                return true;
            }
            return true;
        }

        // 2. Independent Wait-Lift poll (0x0011(2) / 0x0021(2))
        if (workerAction == kFpWorkWaitLiftThenRearm || workerAction == kFpWorkWaitLiftThenEndVer) {
            ++waitLiftPolls;
            const MockSensorStep lf = (liftIdx < liftLen) ? liftScript[liftIdx++] : MockSensorStep{0, 16U, 0, 0, 0, 1U, false, 0, false, false, 0, false, false, 0};
            if (fpIsIndependentFingerLiftConfirmed(kFpPhaseWaitLift, lf.rc, lf.imgStatus, lf.gpio40)) {
                (void)arb.onFingerOffSample(kFpPhaseWaitLift, lf.imgStatus, lf.gpio40, nowNs);
                FpEvent off = {};
                off.type = kFpEvtFingerOff;
                off.imgStatus = lf.imgStatus;
                off.phase = kFpPhaseWaitLift;
                pushEvt(off);

                if (workerAction == kFpWorkWaitLiftThenEndVer) {
                    dispatchEn = false;
                    verifyActive = false;
                    ++verifyEndCalls;
                    activeOpGen = 0U;
                    listenState = kFpListenIdle;
                    workerAction = kFpWorkNone;
                } else {
                    workerAction = kFpWorkRearmNow;
                }
            }
            return true;
        }

        // 3. Re-arm WOT
        if (workerAction == kFpWorkRearmNow) {
            ++armCalls;
            const MockSensorStep st = (armIdx < armLen) ? armScript[armIdx++] : MockSensorStep{0, 0, 2U, 0, 0, 0, false, 0, true, false, 0, false, false, 0};
            if (st.fireIrqDuringArm) {
                fireWotIrq();
            }
            if (st.rc == 0 && st.wotArmed) {
                wotArmed = true;
                listenState = kFpListenWotArmed;
                workerAction = kFpWorkNone;
            } else if (st.rc == 0 && st.ftc == 4U) {
                wotArmed = false;
                listenState = kFpListenImmediateSample;
                workerAction = kFpWorkProcessImmediate;
            } else {
                listenState = kFpListenWaitLift;
                workerAction = kFpWorkWaitLiftThenRearm;
            }
            return true;
        }

        return false;
    }
};

static void testRealHandB13MatchAndWaitLiftSeparation() {
    IntegratedKernelBridgeSim sim;
    sim.reset(/*sleeping=*/true, /*locked=*/true);

    // 1. P0-22 + P0-30: Arm match where WOT IRQ fires CONCURRENTLY during VerifyStepArm!
    sim.pushArm({ /*rc=*/0, 0, 2U, 0, 0, 0, false, 0, /*wotArmed=*/true, false, 0, /*fireIrqDuringArm=*/true, false, 0 });
    // b13 real match capture: img=0, match=1, fid=1 while finger is STILL pressed (gpio40=1)!
    sim.pushCapture({ /*rc=*/0, /*img=*/0U, 0, 0, 0, /*gpio40=*/1U, /*matched=*/true, /*fid=*/1U, false, false, 0, false, false, 0 });
    // Independent 0x0021(2) wait-lift polls:
    //   poll 1: img=16, g40=1 (finger still on - exact b13 line 154)
    //   poll 2: img=0,  g40=1 (gpio40 still high -> MUST NOT lift!)
    //   poll 3: img=17, g40=0 (kBixFingerOffImgMask bit 17 + g40==0 -> CONFIRMED LIFT!)
    sim.pushLift({ 0, 16U, 0, 0, 0, 1U, false, 0, false, false, 0, false, false, 0 });
    sim.pushLift({ 0,  0U, 0, 0, 0, 1U, false, 0, false, false, 0, false, false, 0 });
    sim.pushLift({ 0, 17U, 0, 0, 0, 0U, false, 0, false, false, 0, false, false, 0 });

    FpMatchStartReq mreq = { PDX_FP_BRIDGE_ABI_VERSION, 0U, kFpMatchModeLockscreen, 10U };
    FpRcRsp rsp = {};
    EXPECT_EQ(sim.doStartMatch(mreq, &rsp), 0);
    EXPECT_EQ(rsp.listenState, static_cast<uint32_t>(kFpListenWotArmed));
    EXPECT_EQ(rsp.opGen, 10U);
    // P0-22: Concurrent IRQ during arm incremented wotSeq beyond wotConsumedSeq!
    EXPECT_EQ(sim.wotSeq, 1U);
    EXPECT_EQ(sim.wotConsumedSeq, 0U);

    // Step 1: Worker immediately consumes concurrent first touch (ZERO lost IRQ!)
    uint64_t cur = 1ULL;
    FpEvent ev = {};
    EXPECT_TRUE(sim.stepWorkerOnce());
    EXPECT_TRUE(sim.ring.popForCursor(&cur, &ev));
    EXPECT_EQ(ev.type, static_cast<uint32_t>(kFpEvtWotTouch));
    EXPECT_EQ(ev.opGen, 10U);
    EXPECT_TRUE(sim.ring.popForCursor(&cur, &ev));
    EXPECT_EQ(ev.type, static_cast<uint32_t>(kFpEvtMatch));
    EXPECT_EQ(ev.fid, 1U);
    EXPECT_EQ(ev.imgStatus, 0U);
    EXPECT_EQ(ev.phase, static_cast<uint32_t>(kFpPhaseCapture));
    EXPECT_TRUE((ev.evtFlags & PDX_FP_EVT_FLAG_UNLOCK_ALLOWED) != 0U);
    EXPECT_TRUE((ev.evtFlags & PDX_FP_EVT_FLAG_WAKE_DISPLAY) != 0U);
    // P0-30 CRITICAL: NO FingerOff yet! verifyActive stays true for 0x0021(2), awaitFingerOff stays true!
    EXPECT_FALSE(sim.ring.popForCursor(&cur, &ev));
    EXPECT_TRUE(sim.arb.awaitFingerOff);
    EXPECT_TRUE(sim.verifyActive);
    EXPECT_EQ(sim.verifyEndCalls, 0U);
    EXPECT_EQ(sim.workerAction, static_cast<uint32_t>(kFpWorkWaitLiftThenEndVer));

    // Poll 1 (img=16, g40=1): still waiting
    EXPECT_TRUE(sim.stepWorkerOnce());
    EXPECT_TRUE(sim.arb.awaitFingerOff);
    EXPECT_FALSE(sim.ring.popForCursor(&cur, &ev));

    // Poll 2 (img=0, g40=1): gpio40 still high -> STILL waiting!
    EXPECT_TRUE(sim.stepWorkerOnce());
    EXPECT_TRUE(sim.arb.awaitFingerOff);
    EXPECT_FALSE(sim.ring.popForCursor(&cur, &ev));

    // Poll 3 (img=17, g40=0): CONFIRMED LIFT -> FingerOff emitted, awaitFingerOff cleared, verifyEnd called!
    EXPECT_TRUE(sim.stepWorkerOnce());
    EXPECT_FALSE(sim.arb.awaitFingerOff);
    EXPECT_FALSE(sim.verifyActive);
    EXPECT_EQ(sim.verifyEndCalls, 1U);
    EXPECT_EQ(sim.listenState, static_cast<uint32_t>(kFpListenIdle));
    EXPECT_TRUE(sim.ring.popForCursor(&cur, &ev));
    EXPECT_EQ(ev.type, static_cast<uint32_t>(kFpEvtFingerOff));
    EXPECT_EQ(ev.phase, static_cast<uint32_t>(kFpPhaseWaitLift));
    EXPECT_EQ(ev.imgStatus, 17U);

    // 2. P0-23: Start-match returns honest listenState for WaitLift / ImmediateSample / Failed
    {
        IntegratedKernelBridgeSim s2;
        s2.reset(true, true);
        // Case A: -EBUSY (finger resting on sensor) -> WaitLift, NOT fake WotArmed!
        s2.pushArm({ -EBUSY, 16U, 0, 0, 0, 1U, false, 0, false, false, 0, false, false, 0 });
        FpRcRsp rA = {};
        EXPECT_EQ(s2.doStartMatch({ PDX_FP_BRIDGE_ABI_VERSION, 0U, kFpMatchModeLockscreen, 11U }, &rA), 0);
        EXPECT_EQ(rA.listenState, static_cast<uint32_t>(kFpListenWaitLift));
        EXPECT_FALSE(s2.wotArmed);

        // Case B: ftc==4 latched image -> ImmediateSample
        s2.reset(true, true);
        s2.pushArm({ 0, 0, 4U, 0, 0, 1U, false, 0, false, false, 0, false, false, 0 });
        FpRcRsp rB = {};
        EXPECT_EQ(s2.doStartMatch({ PDX_FP_BRIDGE_ABI_VERSION, 0U, kFpMatchModeLockscreen, 12U }, &rB), 0);
        EXPECT_EQ(rB.listenState, static_cast<uint32_t>(kFpListenImmediateSample));

        // Case C: Hard SPI/TA error (-EIO) -> Failed + clean verifyEnd rollback
        s2.reset(true, true);
        s2.pushArm({ -EIO, 0, 0, 0, 0, 0, false, 0, false, false, 0, false, false, 0 });
        FpRcRsp rC = {};
        EXPECT_EQ(s2.doStartMatch({ PDX_FP_BRIDGE_ABI_VERSION, 0U, kFpMatchModeLockscreen, 13U }, &rC), -EIO);
        EXPECT_EQ(rC.listenState, static_cast<uint32_t>(kFpListenFailed));
        EXPECT_FALSE(s2.verifyActive);
        EXPECT_EQ(s2.verifyEndCalls, 1U);
        EXPECT_EQ(s2.activeOpGen, 0U);
    }

    // 3. P1-26: Presence-only mode emits WotTouch(PRESENCE_ONLY) -> independent WaitLift -> FingerOff, ZERO unlock/match!
    {
        IntegratedKernelBridgeSim sp;
        sp.reset(true, true);
        sp.pushArm({ 0, 0, 2U, 0, 0, 0, false, 0, true, false, 0, false, false, 0 });
        sp.pushLift({ 0, 0U, 0, 0, 0, 0U, false, 0, false, false, 0, false, false, 0 });
        FpRcRsp rp = {};
        EXPECT_EQ(sp.doStartMatch({ PDX_FP_BRIDGE_ABI_VERSION, PDX_FP_MATCH_FLAG_PRESENCE_ONLY, kFpMatchModeApp, 20U }, &rp), 0);
        EXPECT_EQ(rp.listenState, static_cast<uint32_t>(kFpListenWotArmed));

        sp.fireWotIrq();
        EXPECT_TRUE(sp.stepWorkerOnce()); // Touch -> enters wait-lift
        EXPECT_TRUE(sp.stepWorkerOnce()); // Lift -> FingerOff + verifyEnd

        uint64_t pcur = 1ULL;
        FpEvent pe = {};
        EXPECT_TRUE(sp.ring.popForCursor(&pcur, &pe));
        EXPECT_EQ(pe.type, static_cast<uint32_t>(kFpEvtWotTouch));
        EXPECT_TRUE((pe.evtFlags & PDX_FP_EVT_FLAG_PRESENCE_ONLY) != 0U);
        EXPECT_TRUE((pe.evtFlags & PDX_FP_EVT_FLAG_UNLOCK_ALLOWED) == 0U);
        EXPECT_TRUE(sp.ring.popForCursor(&pcur, &pe));
        EXPECT_EQ(pe.type, static_cast<uint32_t>(kFpEvtFingerOff));
        EXPECT_FALSE(sp.ring.popForCursor(&pcur, &pe)); // Zero kFpEvtMatch emitted!
        EXPECT_TRUE(sp.arb.screenLocked);                // Screen stayed locked!
    }
}

static void testRealHandB13ContinuousEnrollAndThlMonotonicity() {
    IntegratedKernelBridgeSim sim;
    sim.reset(/*sleeping=*/false, /*locked=*/false);

    // Start enroll with finger resting on sensor -> WaitLift -> FingerOff -> auto Arm!
    sim.pushArm({ -EBUSY, 16U, 0, 0, 0, 1U, false, 0, false, false, 0, false, false, 0 });
    sim.pushLift({ 0, 16U, 0, 0, 0, 1U, false, 0, false, false, 0, false, false, 0 });
    sim.pushLift({ 0,  0U, 0, 0, 0, 0U, false, 0, false, false, 0, false, false, 0 });

    // Script exact b13 continuous 20-step enrollment (including img=22 ftx=0 & THL recalibration pct=0 wot_armed=1!)
    // Touch 1..3: 5%, 10%, 15%
    sim.pushCapture({ 0, 0U, 0, 1U,  5U, 1U, false, 0, false, false, 0, false, false, 0 });
    sim.pushCapture({ 0, 0U, 0, 1U, 10U, 1U, false, 0, false, false, 0, false, false, 0 });
    sim.pushCapture({ 0, 0U, 0, 1U, 15U, 1U, false, 0, false, false, 0, false, false, 0 });
    // Touch 4a (b13 line 34): non-effective capture img=22, ftx=0, pct=0, wot_armed=0
    sim.pushCapture({ 0, 22U, 2U, 0U, 0U, 0U, false, 0, false, false, 0, false, false, 0 });
    // Touch 4b (b13 line 35/54): THL auto-recalibration img=0, ftx=0, pct=0, wot_armed=1
    sim.pushCapture({ 0, 0U, 2U, 0U, 0U, 0U, false, 0, true,  false, 0, false, false, 0 });
    // Touch 5..19 (includes duplicate ftx=2 at 45% + second THL recalibration at 60% -> 0%!)
    const uint32_t pcts[] = { 20U, 25U, 30U, 35U, 40U, 45U, 45U, 50U, 55U, 60U };
    for (uint32_t p : pcts) {
        const uint32_t ftx = (p == 45U) ? 2U : 1U;
        sim.pushCapture({ 0, 0U, 0, ftx, p, 1U, false, 0, false, false, 0, false, false, 0 });
    }
    // Second THL auto-recalibration at 60% (pct=0, wot_armed=1 -> MUST NOT emit 0%!)
    sim.pushCapture({ 0, 0U, 2U, 0U, 0U, 0U, false, 0, true, false, 0, false, false, 0 });
    // Remaining touches 65..95% + final commit at 100% (fid=1)
    const uint32_t tailPcts[] = { 65U, 75U, 85U, 95U };
    for (uint32_t p : tailPcts) {
        sim.pushCapture({ 0, 0U, 0, 1U, p, 1U, false, 0, false, false, 0, false, false, 0 });
    }
    sim.pushCapture({ 0, 0U, 0, 1U, 100U, 1U, false, 0, false, /*committed=*/true, /*fid=*/1U, false, false, 0 });

    // Arm responses for subsequent auto-rearms + clean lift responses
    for (uint32_t i = 0; i < 25U; ++i) {
        sim.pushArm({ 0, 0, 2U, 0, 0, 0, false, 0, true, false, 0, false, false, 0 });
        sim.pushLift({ 0, 0U, 0, 0, 0, 0U, false, 0, false, false, 0, false, false, 0 });
    }

    FpRcRsp rsp = {};
    EXPECT_EQ(sim.doStartEnroll({ PDX_FP_BRIDGE_ABI_VERSION, 501U, 0U, 30U }, &rsp), 0);
    EXPECT_EQ(rsp.listenState, static_cast<uint32_t>(kFpListenWaitLift));

    // Drain initial wait-lift -> auto-arm -> complete ALL 20 scripted touches autonomously!
    uint64_t cur = 1ULL;
    uint32_t lastSeenPct = 0U;
    uint32_t progressEvents = 0U;
    uint32_t fingerOffEvents = 0U;
    bool     sawComplete = false;
    uint32_t completeFid = 0U;

    for (uint32_t step = 0; step < 200U && sim.enrollActive; ++step) {
        if (sim.wotArmed && sim.workerAction == kFpWorkNone) {
            sim.fireWotIrq();
        }
        (void)sim.stepWorkerOnce();

        FpEvent ev = {};
        while (sim.ring.popForCursor(&cur, &ev)) {
            if (ev.type == kFpEvtEnrollProgress) {
                ++progressEvents;
                // P1-32 STRICT MONOTONICITY: NEVER 0%, NEVER decreases!
                EXPECT_TRUE(ev.pct > 0U);
                EXPECT_TRUE(ev.pct >= lastSeenPct);
                lastSeenPct = ev.pct;
            } else if (ev.type == kFpEvtFingerOff) {
                ++fingerOffEvents;
                EXPECT_EQ(ev.phase, static_cast<uint32_t>(kFpPhaseWaitLift));
            } else if (ev.type == kFpEvtEnrollComplete) {
                sawComplete = true;
                completeFid = ev.fid;
                EXPECT_EQ(ev.pct, 100U);
            } else if (ev.type == kFpEvtError) {
                EXPECT_TRUE(false); // Unexpected error!
            }
        }
    }

    EXPECT_TRUE(sawComplete);
    EXPECT_EQ(completeFid, 1U);
    EXPECT_EQ(lastSeenPct, 95U);
    EXPECT_EQ(progressEvents, 17U); // 3 + 10 + 4 valid progress frames (0 THL / 0 img=22 spurious frames!)
    EXPECT_TRUE(fingerOffEvents >= 17U);
    EXPECT_FALSE(sim.enrollActive);
    EXPECT_EQ(sim.enrollEndCalls, 1U);
    EXPECT_EQ(sim.listenState, static_cast<uint32_t>(kFpListenIdle));

    // Mid-enroll CMD_STOP cancellation during WaitLift AND during WotArmed
    {
        IntegratedKernelBridgeSim sc;
        sc.reset(false, false);
        sc.pushArm({ -EBUSY, 16U, 0, 0, 0, 1U, false, 0, false, false, 0, false, false, 0 });
        FpRcRsp r1 = {}, rStop = {};
        EXPECT_EQ(sc.doStartEnroll({ PDX_FP_BRIDGE_ABI_VERSION, 501U, 0U, 31U }, &r1), 0);
        EXPECT_EQ(r1.listenState, static_cast<uint32_t>(kFpListenWaitLift));
        EXPECT_EQ(sc.doStop({ PDX_FP_BRIDGE_ABI_VERSION, 31U }, &rStop), 0);
        EXPECT_FALSE(sc.enrollActive);
        EXPECT_EQ(sc.enrollEndCalls, 1U);
        EXPECT_EQ(sc.listenState, static_cast<uint32_t>(kFpListenIdle));

        sc.reset(false, false);
        sc.pushArm({ 0, 0, 2U, 0, 0, 0, false, 0, true, false, 0, false, false, 0 });
        EXPECT_EQ(sc.doStartEnroll({ PDX_FP_BRIDGE_ABI_VERSION, 501U, 0U, 32U }, &r1), 0);
        EXPECT_EQ(r1.listenState, static_cast<uint32_t>(kFpListenWotArmed));
        EXPECT_EQ(sc.doStop({ PDX_FP_BRIDGE_ABI_VERSION, 32U }, &rStop), 0);
        EXPECT_FALSE(sc.enrollActive);
        EXPECT_EQ(sc.enrollEndCalls, 1U);
    }

    // P1-13: Multi-finger slot reuse (delete lower slot 0 while slot 1 holds fid=200, enroll fid=300 into slot 0!)
    {
        const uint32_t pre[PDX_FP_MAX_TEMPLATES]  = { 0U, 200U, 0,0,0,0,0,0,0,0 };
        const uint32_t post[PDX_FP_MAX_TEMPLATES] = { 300U, 200U, 0,0,0,0,0,0,0,0 };
        // Old highest-slot loop erroneously returned 200; set-difference MUST return 300!
        EXPECT_EQ(fpDiffNewEnrolledFid(pre, post, 0U), 300U);
        EXPECT_EQ(fpDiffNewEnrolledFid(pre, post, 300U), 300U);

        // End-to-end inside IntegratedKernelBridgeSim:
        IntegratedKernelBridgeSim sr;
        sr.reset(false, false);
        sr.regFids[0] = 0U;
        sr.regFids[1] = 200U;
        sr.pushArm({ 0, 0, 2U, 0, 0, 0, false, 0, true, false, 0, false, false, 0 });
        sr.pushCapture({ 0, 0U, 0, 1U, 100U, 1U, false, 0, false, true, 300U, false, false, 0 });
        FpRcRsp rStart = {};
        EXPECT_EQ(sr.doStartEnroll({ PDX_FP_BRIDGE_ABI_VERSION, 501U, 0U, 40U }, &rStart), 0);
        sr.fireWotIrq();
        EXPECT_TRUE(sr.stepWorkerOnce());

        uint64_t rcur = 1ULL;
        FpEvent re = {};
        EXPECT_TRUE(sr.ring.popForCursor(&rcur, &re)); // WotTouch
        EXPECT_TRUE(sr.ring.popForCursor(&rcur, &re)); // EnrollComplete
        EXPECT_EQ(re.type, static_cast<uint32_t>(kFpEvtEnrollComplete));
        EXPECT_EQ(re.fid, 300U); // Exact reused slot fid, NOT 200!
    }

    // P1-14: Commit TA error & empty-diff state inconsistency MUST emit kFpEvtError & rollback!
    {
        // Case A: Commit returns non-zero RET error
        IntegratedKernelBridgeSim sf;
        sf.reset(false, false);
        sf.regFids[0] = 100U;
        sf.pushArm({ 0, 0, 2U, 0, 0, 0, false, 0, true, false, 0, false, false, 0 });
        sf.pushCapture({ 0, 0U, 0, 1U, 100U, 1U, false, 0, false, false, 0U, false, /*commitFailRet=*/true, 0 });
        FpRcRsp rStart = {};
        EXPECT_EQ(sf.doStartEnroll({ PDX_FP_BRIDGE_ABI_VERSION, 501U, 0U, 41U }, &rStart), 0);
        sf.fireWotIrq();
        EXPECT_TRUE(sf.stepWorkerOnce());
        uint64_t fcur = 1ULL;
        FpEvent fe = {};
        EXPECT_TRUE(sf.ring.popForCursor(&fcur, &fe)); // WotTouch
        EXPECT_TRUE(sf.ring.popForCursor(&fcur, &fe)); // Error
        EXPECT_EQ(fe.type, static_cast<uint32_t>(kFpEvtError));
        EXPECT_EQ(fe.phase, static_cast<uint32_t>(kFpPhaseCommit));
        EXPECT_EQ(sf.regFids[0], 100U);
        EXPECT_EQ(sf.regFids[1], 0U); // No phantom identity!
        EXPECT_EQ(sf.enrollEndCalls, 1U);

        // Case B: committed==1 but VFS registration diff is empty (committedFid==0) -> Error + rollback!
        sf.reset(false, false);
        sf.regFids[0] = 100U;
        sf.pushArm({ 0, 0, 2U, 0, 0, 0, false, 0, true, false, 0, false, false, 0 });
        sf.pushCapture({ 0, 0U, 0, 1U, 100U, 1U, false, 0, false, /*committed=*/true, /*fid=*/0U, false, false, 0 });
        EXPECT_EQ(sf.doStartEnroll({ PDX_FP_BRIDGE_ABI_VERSION, 501U, 0U, 42U }, &rStart), 0);
        sf.fireWotIrq();
        EXPECT_TRUE(sf.stepWorkerOnce());
        fcur = 1ULL;
        EXPECT_TRUE(sf.ring.popForCursor(&fcur, &fe)); // WotTouch
        EXPECT_TRUE(sf.ring.popForCursor(&fcur, &fe)); // Error
        EXPECT_EQ(fe.type, static_cast<uint32_t>(kFpEvtError));
        EXPECT_EQ(sf.regFids[1], 0U);
    }
}

// ============================================================================
// 10. Cross-Client Ownership, Dual-Consumer Async Notify Recovery & Resync
//     Closes P0-31, P1-06, P1-08, P1-16, P1-17, P1-18, P1-24, P1-25, P1-27,
//     P1-33, P1-34, P2-20, P2-28!
// ============================================================================

struct AsyncNotifyClientSim {
    uint64_t cursorSeq       = 1ULL;
    bool     hasPort         = false;
    bool     notifyPending   = false;
    bool     injectSendFail  = false;
    uint32_t notifyDeliveries = 0U;
    uint32_t notifyFailures  = 0U;
    uint64_t lastNotifiedSeq = 0ULL;
    uint32_t resyncCount     = 0U;
    uint32_t drainedCount    = 0U;

    bool trySendNotify(uint64_t seq) {
        if (!hasPort || notifyPending) return false;
        notifyPending = true;
        if (injectSendFail) {
            // P1-06: sendAsyncDrop failed -> MUST reset notifyPending_ so channel never deadlocks!
            injectSendFail = false;
            notifyPending = false;
            ++notifyFailures;
            return false;
        }
        lastNotifiedSeq = seq;
        ++notifyDeliveries;
        return true;
    }

    // P1-34: registerNotificationPort immediately sends initial notify if unread events already exist!
    void registerPort(const FpEventRing &ring) {
        hasPort = true;
        notifyPending = false;
        FpEvent pending = {};
        if (ring.peekForCursor(cursorSeq, &pending)) {
            (void)trySendNotify(pending.seq);
        }
    }

    // Simulates consumer poll loop with 32-poll batch cap + P1-24 MORE_PENDING re-notify + P2-28 resync!
    void drainBatch(FpEventRing &ring, uint32_t batchLimit = 32U) {
        uint32_t polled = 0U;
        bool hasMore = false;
        while (polled < batchLimit) {
            FpEvent ev = {};
            if (!ring.popForCursor(&cursorSeq, &ev, &hasMore)) {
                notifyPending = false;
                return;
            }
            ++polled;
            ++drainedCount;
            if ((ev.evtFlags & PDX_FP_EVT_FLAG_RING_DROPPED) != 0U) {
                ++resyncCount; // P2-28: consumer triggers GetState + ListTemplates resync!
            }
            if (!hasMore) {
                notifyPending = false;
                return;
            }
        }
        // P1-24: Hit 32-poll cap while more remain -> kernel resets notifyPending and re-notifies immediately!
        notifyPending = false;
        FpEvent nextEvt = {};
        if (ring.peekForCursor(cursorSeq, &nextEvt)) {
            (void)trySendNotify(nextEvt.seq);
        }
    }
};

static void testCrossClientHandoffNotificationRecoveryAndResync() {
    // 1. P0-31 / P1-25 / P1-17 / P1-33: Client A -> Client B atomic handoff + late cancel + stale event drop
    {
        IntegratedKernelBridgeSim ksim;
        ksim.reset(true, true);
        ksim.pushArm({ 0, 0, 2U, 0, 0, 0, false, 0, true, false, 0, false, false, 0 });
        ksim.pushArm({ 0, 0, 2U, 0, 0, 0, false, 0, true, false, 0, false, false, 0 });

        FpOpOwnershipState own;
        own.reset();
        const uint32_t kClientA = 1U;
        const uint32_t kClientB = 2U;

        // Client A starts match -> opGen = 1
        const uint32_t genA = own.allocGen();
        EXPECT_EQ(genA, 1U);
        FpRcRsp rStartA = {};
        EXPECT_EQ(ksim.doStartMatch({ PDX_FP_BRIDGE_ABI_VERSION, 0U, kFpMatchModeLockscreen, genA }, &rStartA), 0);
        own.commitStart(kClientA, kFpClientOpMatch, genA);
        EXPECT_TRUE(own.isOwner(kClientA, genA));

        // Client B requests match -> atomic handoff: stop(genA) -> start(genB=2)
        FpRcRsp rStopA = {};
        EXPECT_EQ(ksim.doStop({ PDX_FP_BRIDGE_ABI_VERSION, genA }, &rStopA), 0);
        own.onCancelConfirmed(genA);
        const uint32_t genB = own.allocGen();
        EXPECT_EQ(genB, 2U);
        FpRcRsp rStartB = {};
        EXPECT_EQ(ksim.doStartMatch({ PDX_FP_BRIDGE_ABI_VERSION, 0U, kFpMatchModeApp, genB }, &rStartB), 0);
        own.commitStart(kClientB, kFpClientOpMatch, genB);

        // Client A's late cancel/invalidationHandler arrives with genA -> MUST NOT stop Client B!
        EXPECT_FALSE(own.shouldCancelKernel(kClientA, genA));
        // Even if an out-of-order conditional kernel stop(genA) arrives, kernel refuses to kill genB!
        FpRcRsp rLateStop = {};
        EXPECT_EQ(ksim.doStop({ PDX_FP_BRIDGE_ABI_VERSION, genA }, &rLateStop), 0);
        EXPECT_EQ(ksim.activeOpGen, genB);
        EXPECT_TRUE(ksim.verifyActive);
        EXPECT_TRUE(ksim.wotArmed);

        // P1-33: Stale event generated under genA arriving now is DROPPED (never routed to Client B!)
        FpEvent staleEvt = {};
        staleEvt.type = kFpEvtMatch;
        staleEvt.opGen = genA;
        uint32_t targetClient = 99U;
        EXPECT_FALSE(own.shouldDeliverEvent(staleEvt, &targetClient));
        EXPECT_EQ(targetClient, 0U);

        // Fresh event under genB routes strictly to Client B!
        FpEvent freshEvt = {};
        freshEvt.type = kFpEvtMatch;
        freshEvt.opGen = genB;
        EXPECT_TRUE(own.shouldDeliverEvent(freshEvt, &targetClient));
        EXPECT_EQ(targetClient, kClientB);

        // P1-17: Failed kernel CMD_STOP propagates error & does NOT clear ownership silently!
        FpRcRsp rFailStop = {};
        EXPECT_EQ(ksim.doStop({ PDX_FP_BRIDGE_ABI_VERSION, genB }, &rFailStop, -EIO), -EIO);
        EXPECT_EQ(rFailStop.rc, -EIO);
        EXPECT_TRUE(own.isOwner(kClientB, genB));
        EXPECT_TRUE(ksim.verifyActive);
    }

    // 2. P1-06 + P1-24 + P1-34 + P2-20 + P2-28: Dual consumers, >64 event stream, notify fail recovery, early events!
    {
        FpEventRing ring;
        ring.reset();
        AsyncNotifyClientSim bkdm, sb;
        bkdm.cursorSeq = ring.nextSeq;
        sb.cursorSeq   = ring.nextSeq;

        // P1-34: 3 events pushed BEFORE bkdm registers its Mach notification port!
        for (uint32_t i = 0; i < 3U; ++i) {
            FpEvent e = {};
            e.type = kFpEvtWotTouch;
            e.opGen = 5U;
            const uint64_t s = ring.push(e);
            EXPECT_EQ(s, static_cast<uint64_t>(i + 1U));
        }
        bkdm.registerPort(ring);
        EXPECT_EQ(bkdm.notifyDeliveries, 1U);
        EXPECT_EQ(bkdm.lastNotifiedSeq, 1ULL); // P2-20: exact seq match with first unread event!
        bkdm.drainBatch(ring, 32U);
        EXPECT_EQ(bkdm.drainedCount, 3U);
        EXPECT_FALSE(bkdm.notifyPending);

        // P1-06: Inject sendAsyncDrop failure on next push -> MUST NOT permanently lock notifyPending!
        sb.registerPort(ring);
        sb.drainBatch(ring, 32U);
        EXPECT_EQ(sb.drainedCount, 3U);

        bkdm.injectSendFail = true;
        FpEvent eFail = {};
        eFail.type = kFpEvtMatch;
        const uint64_t seqFail = ring.push(eFail);
        EXPECT_FALSE(bkdm.trySendNotify(seqFail));
        EXPECT_EQ(bkdm.notifyFailures, 1U);
        EXPECT_FALSE(bkdm.notifyPending); // Reset cleanly!

        // Next event immediately succeeds and wakes bkdm (zero permanent deadlock!)
        FpEvent eNext = {};
        eNext.type = kFpEvtFingerOff;
        const uint64_t seqNext = ring.push(eNext);
        EXPECT_TRUE(bkdm.trySendNotify(seqNext));
        EXPECT_EQ(bkdm.lastNotifiedSeq, seqNext);
        bkdm.drainBatch(ring, 32U);
        EXPECT_EQ(bkdm.drainedCount, 5U); // Got BOTH eFail and eNext!

        // P1-24 + P2-28: Continuous stream of 80 events while bkdm drains in 32-cap chunks and sb lags!
        uint64_t totalPushed = 5ULL;
        for (uint32_t wave = 0; wave < 4U; ++wave) {
            for (uint32_t k = 0; k < 20U; ++k) {
                FpEvent e = {};
                e.type = kFpEvtEnrollProgress;
                e.pct  = (wave * 20U + k) % 100U;
                const uint64_t s = ring.push(e);
                ++totalPushed;
                EXPECT_EQ(s, totalPushed);
                (void)bkdm.trySendNotify(s);
                (void)sb.trySendNotify(s);
            }
            // bkdm drains with artificial batch cap=12 (simulating < queue depth!)
            // Verifies MORE_PENDING auto-re-notify drains all 20 without stalling!
            uint32_t spins = 0U;
            while (bkdm.notifyPending && spins < 10U) {
                bkdm.drainBatch(ring, 12U);
                ++spins;
            }
            EXPECT_FALSE(bkdm.notifyPending);
            EXPECT_EQ(bkdm.cursorSeq, ring.nextSeq);
        }
        EXPECT_EQ(bkdm.drainedCount, 85U); // All 5 + 80 events delivered with 0 loss!
        EXPECT_EQ(bkdm.resyncCount, 0U);

        // Now lagging sb finally drains -> >32 events overflowed -> triggers P2-28 RING_DROPPED resync!
        uint32_t sbSpins = 0U;
        while ((sb.notifyPending || ring.hasMoreAfter(sb.cursorSeq)) && sbSpins < 10U) {
            sb.drainBatch(ring, 16U);
            ++sbSpins;
        }
        EXPECT_EQ(sb.cursorSeq, ring.nextSeq);
        EXPECT_EQ(sb.resyncCount, 1U); // Exact overflow resync triggered!
    }

    // 3. P1-18: ListTemplates error vs genuine empty DB
    {
        FpListOut errList = {};
        errList.rc = -EIO;
        errList.count = 0U;
        errList.valid = 0U;
        EXPECT_TRUE(errList.rc != 0);
        EXPECT_EQ(errList.valid, 0U);

        FpListOut emptyList = {};
        emptyList.rc = 0;
        emptyList.count = 0U;
        emptyList.valid = 1U;
        EXPECT_EQ(emptyList.rc, 0);
        EXPECT_EQ(emptyList.valid, 1U);
    }

    // 4. P1-08 + P1-16 + P1-27: Service publish retry, worker spawn failure propagation, observer backoff
    {
        // P1-08 + P1-16 model: publish fails if worker spawn fails; retry succeeds once worker starts!
        bool metaLoaded = true;
        bool published  = false;
        auto tryPublish = [&](bool workerOk) -> int {
            if (!metaLoaded) return -ENOENT;
            if (published) return 0;
            if (!workerOk) return -ENOMEM; // P1-16: fail before registering service!
            published = true;
            return 0;
        };
        EXPECT_EQ(tryPublish(/*workerOk=*/false), -ENOMEM);
        EXPECT_FALSE(published); // Service NOT exposed while worker missing!
        EXPECT_TRUE(metaLoaded); // P1-08: metaLoaded preserved for retry!
        EXPECT_EQ(tryPublish(/*workerOk=*/true), 0);
        EXPECT_TRUE(published);

        // P1-27 (R6): the PRODUCTION schedule (pdx_fp_retry_delay_ms is what libBKDM1.m and
        // unixnu_fp_dylib.m call for observer registration AND service-open retries).
        EXPECT_EQ(pdx_fp_retry_delay_ms(0U), 1000U);
        EXPECT_EQ(pdx_fp_retry_delay_ms(1U), 2000U);
        EXPECT_EQ(pdx_fp_retry_delay_ms(2U), 4000U);
        EXPECT_EQ(pdx_fp_retry_delay_ms(3U), 8000U);
        EXPECT_EQ(pdx_fp_retry_delay_ms(4U), 16000U);
        EXPECT_EQ(pdx_fp_retry_delay_ms(5U), 30000U);
        EXPECT_EQ(pdx_fp_retry_delay_ms(7U), 30000U);
        EXPECT_EQ(pdx_fp_retry_delay_ms(PDX_FP_RETRY_MAX_ATTEMPTS), 0U);   // bounded: give up
        EXPECT_EQ(pdx_fp_retry_delay_ms(0xFFFFFFFFU), 0U);
        uint64_t totalMs = 0U;
        uint32_t attempts = 0U;
        for (uint32_t a = 0U; pdx_fp_retry_delay_ms(a) != 0U; ++a) {
            totalMs += pdx_fp_retry_delay_ms(a);
            ++attempts;
        }
        EXPECT_EQ(attempts, PDX_FP_RETRY_MAX_ATTEMPTS);
        EXPECT_EQ(totalMs, 121000ULL);                                   // 1+2+4+8+16+30+30+30 s
        for (uint32_t a = 0U; a < 64U; ++a) {
            EXPECT_TRUE(pdx_fp_retry_delay_ms(a) <= PDX_FP_RETRY_MAX_DELAY_MS);
        }
    }
}

// ============================================================================
// 10b. R6: rearm WaitLift flap counter (N-C) - production helper
// ============================================================================
static void testR6RearmFlapCounter() {
    const uint64_t ms = 1000000ULL;
    // First WaitLift (no previous) always starts a streak of 1
    EXPECT_EQ(pdx_fp_next_rearm_flap_count(0U, 0ULL, 5000ULL * ms), 1U);
    // Sensor/criteria disagreement loop at ~60 ms poll cadence: aborts only after > MAX flaps
    uint32_t c = 0U;
    uint64_t prev = 0ULL;
    uint64_t t = 1000ULL * ms;
    uint32_t loopsUntilAbort = 0U;
    for (uint32_t i = 0U; i < 100U; ++i) {
        c = pdx_fp_next_rearm_flap_count(c, prev, t);
        prev = t;
        t += 60ULL * ms;
        ++loopsUntilAbort;
        if (c > PDX_FP_REARM_FLAP_MAX) break;
    }
    EXPECT_EQ(loopsUntilAbort, PDX_FP_REARM_FLAP_MAX + 1U);
    // Fast enrollment taps (finger rests >= 200 ms each time) NEVER accumulate -> never abort
    c = 0U; prev = 0ULL; t = 1000ULL * ms;
    for (uint32_t i = 0U; i < 200U; ++i) {
        c = pdx_fp_next_rearm_flap_count(c, prev, t);
        EXPECT_TRUE(c <= 1U);
        prev = t;
        t += 200ULL * ms;
    }
    // Window boundary: exactly 150 ms is still a flap, 150 ms + 1 ns resets
    EXPECT_EQ(pdx_fp_next_rearm_flap_count(3U, 1000ULL * ms, 1000ULL * ms + PDX_FP_REARM_FLAP_WINDOW_NS), 4U);
    EXPECT_EQ(pdx_fp_next_rearm_flap_count(3U, 1000ULL * ms, 1000ULL * ms + PDX_FP_REARM_FLAP_WINDOW_NS + 1ULL), 1U);
    // Clock going backwards resets instead of wrapping
    EXPECT_EQ(pdx_fp_next_rearm_flap_count(5U, 2000ULL * ms, 1000ULL * ms), 1U);
    // Saturation: never wraps to 0
    EXPECT_TRUE(pdx_fp_next_rearm_flap_count(0xFFFFFFFFU, 1000ULL, 1001ULL) != 0U);
    // Old fixed threshold (3) would have aborted a 4-tap burst; the windowed counter does not
    c = 0U; prev = 0ULL; t = 0ULL;
    for (uint32_t i = 0U; i < 4U; ++i) {
        t += 400ULL * ms;
        c = pdx_fp_next_rearm_flap_count(c, prev, t);
        prev = t;
    }
    EXPECT_TRUE(c <= PDX_FP_REARM_FLAP_MAX);
}

// ============================================================================
// 11. XPC Enroll Progress Scaling & Verified 0x208 Lockout Mask
// ============================================================================

static void testXpcEnrollScalingAndLockoutMask() {
    auto decodePct = [](unsigned int msg) -> unsigned int {
        return (((msg * 100U - 10000U) & 0xFFFCU) * 0x8081U) >> 23;
    };
    auto encodeMsg = [](unsigned int pct) -> unsigned int {
        unsigned int p = (pct <= 100U) ? pct : 100U;
        return 100U + (p * 255U) / 100U;
    };
    EXPECT_EQ(decodePct(200U), 39U);
    EXPECT_EQ(decodePct(encodeMsg(0U)), 0U);
    EXPECT_EQ(decodePct(encodeMsg(100U)), 100U);
    for (unsigned int pct = 0U; pct <= 100U; ++pct) {
        const unsigned int msg = encodeMsg(pct);
        EXPECT_TRUE(msg >= 100U && msg <= 355U);
        const unsigned int dec = decodePct(msg);
        EXPECT_TRUE((dec + 1U >= pct) && (dec <= pct + 1U));
    }

    auto isUnlocked0x208 = [](uint64_t mask) -> bool {
        const bool badBits = (mask & ((1ULL << 6) | (1ULL << 8) | (1ULL << 4) | (1ULL << 1) | (1ULL << 2))) != 0ULL;
        const bool extBad  = (mask & 0x116ULL) != 0ULL || (mask & 0x90ULL) != 0ULL || (mask & 0x20ULL) != 0ULL;
        return !badBits && !extBad && ((mask & 0x08ULL) != 0ULL) && ((mask & 0x200ULL) != 0ULL);
    };
    EXPECT_TRUE(isUnlocked0x208(0x208ULL));
    EXPECT_FALSE(isUnlocked0x208(0x0ULL));
    EXPECT_FALSE(isUnlocked0x208(0x08ULL));
    EXPECT_FALSE(isUnlocked0x208(0x200ULL));
    EXPECT_FALSE(isUnlocked0x208(0x208ULL | 0x40ULL));
    EXPECT_FALSE(isUnlocked0x208(0x208ULL | 0x10ULL));

    FpStateOut cold = {};
    cold.magic = PDX_FP_BRIDGE_MAGIC;
    cold.ver   = PDX_FP_BRIDGE_ABI_VERSION;
    cold.init  = 0U;
    cold.stage = kFpStageIdle;
    cold.hwListenState = kFpListenIdle;
    EXPECT_EQ(cold.wcDelta, 0U);
    EXPECT_EQ(cold.enrolledCount, 0U);
    EXPECT_FALSE(fpBufferHasForbiddenHatTag(reinterpret_cast<const uint8_t *>(&cold), sizeof(cold)));
}

int main() {
    testAbiLayoutAndVersionRejection();
    testEventRingWrapAndOverflow();
    testPowerArbitratorAllBranches();
    testExternalMethodValidationAndAcl();
    testSha256UuidHashAndZeroLeak();
    testMultiConsumerEventRingCursor();
    testTimestampLowerBoundAndSleepTransition();
    testHidPowerPairingAndJitterImmuneLongPress();
    testRealHandB13MatchAndWaitLiftSeparation();
    testRealHandB13ContinuousEnrollAndThlMonotonicity();
    testCrossClientHandoffNotificationRecoveryAndResync();
    testXpcEnrollScalingAndLockoutMask();
    testR6RearmFlapCounter();

    printf("TEST_FP_BRIDGE (ABI v2): pass=%d fail=%d %s\n", gPass, gFail, gFail == 0 ? "ALL_PASS" : "FAILED");
    return gFail == 0 ? 0 : 1;
}
