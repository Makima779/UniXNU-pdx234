// Volatile, device-wide policy. Caller serializes every access with gHub.lock.
#pragma once
#ifndef PDX_FP_LOCKOUT
#define PDX_FP_LOCKOUT 1
#endif

constexpr uint32_t kFpQueryLockout = 9;
constexpr int32_t kFpCooldown = -35; // Darwin -EAGAIN, query selector 9 for seconds
struct FpLockoutInfo {
    uint32_t seconds;
    uint32_t failures;
};
static_assert(kFpSelCount == kFpQueryLockout, "selector collision");
static_assert(sizeof(FpLockoutInfo) == 8 && alignof(FpLockoutInfo) == 4 &&
              offsetof(FpLockoutInfo, failures) == 4, "lockout ABI");
static_assert(sizeof(FpRcRsp) == 12 && alignof(FpRcRsp) == 4, "legacy reply ABI");

// Selector 2 accepts either the v2 size or this explicitly requested extension.
struct FpTimedMatchRsp {
    FpRcRsp legacy;
    uint32_t seconds;
};
static_assert(sizeof(FpTimedMatchRsp) == 16 && alignof(FpTimedMatchRsp) == 4 &&
              offsetof(FpTimedMatchRsp, legacy) == 0 && offsetof(FpTimedMatchRsp, seconds) == 12,
              "timed match ABI");

struct FpLockout {
    uint64_t since;
    uint32_t failures;

    uint32_t remaining(uint64_t now) {
#if PDX_FP_LOCKOUT
        if (failures >= 5U) {
            // Unsigned elapsed time also works across a uint64_t nanosecond wrap.
            const uint64_t elapsed = now - since;
            if (elapsed < 60000000000ULL)
                return 60U - static_cast<uint32_t>(elapsed / 1000000000ULL);
            failures = 0;
            since = 0;
        }
#else
        (void)now;
#endif
        return 0;
    }

    bool record(uint64_t now, const FpEvent &event, bool presence, bool cancelled, int rc) {
#if PDX_FP_LOCKOUT
        if (presence || cancelled || rc || event.wcDelta || event.code ||
            event.phase != kFpPhaseCapture || (event.evtFlags & PDX_FP_EVT_FLAG_PRESENCE_ONLY) ||
            remaining(now)) return false;
        if (event.type == kFpEvtMatch) failures = 0;
        if (event.type == kFpEvtNoMatch && ++failures == 5U) {
            since = now;
            return true;
        }
#else
        (void)now; (void)event; (void)presence; (void)cancelled; (void)rc;
#endif
        return false;
    }
};
