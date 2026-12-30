// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 NM-PERF-SPEEDUP-OFFLINE: Q1/Q2 dynamic EPSS L3 OPP scaling & bounded init retry policy (pure integer, host-testable).
#pragma once
#include <stdint.h>
#include <stdbool.h>

#ifndef PDX_L3_DYNAMIC
#define PDX_L3_DYNAMIC 1
#endif

static constexpr unsigned kPdxL3DownHoldTicks = 6u;
static constexpr uint32_t kPdxL3MaxGovRetries = 300u;
static constexpr uint32_t kPdxL3MaxPollRetries = 60u;

struct PdxL3PolicyState {
    unsigned cur;
    unsigned downHold;
    bool     wasDark;
    uint32_t upCount;
    uint32_t downCount;
    uint32_t sleepDrops;
    uint32_t wakeBoosts;
};

struct PdxL3Input {
    bool     dynamicEnabled;
    bool     dark;
    bool     boost;
    bool     rboost;
    bool     framing;
    uint32_t framePct;       // 0..100
    uint32_t busy[3];        // 0..1000 per mille per cluster
    uint32_t domRatioPm[3];  // 0..1000 current cluster voted freq / max freq
};

static inline unsigned pdx_l3_pick_for_pm(const uint32_t *khz, unsigned count, uint32_t wantPm) {
    if (count <= 1u) return 0u;
    if (wantPm >= 1000u) return count - 1u;
    const uint64_t top = khz[count - 1u];
    unsigned idx = 0u;
    while (idx + 1u < count && (uint64_t)khz[idx] * 1000ull < top * wantPm) {
        ++idx;
    }
    return idx;
}

static inline bool pdx_l3_step(PdxL3PolicyState *st, const uint32_t *khz, unsigned count, const PdxL3Input *in) {
    if (!st || !khz || !count || !in) return false;
    const unsigned top = count - 1u;
    if (st->cur > top) st->cur = top;

    if (!in->dynamicEnabled) {
        st->downHold = 0u;
        st->wasDark = in->dark;
        if (st->cur != top) {
            st->cur = top;
            ++st->upCount;
            return true;
        }
        return false;
    }

    uint32_t busiest = in->busy[0];
    if (in->busy[1] > busiest) busiest = in->busy[1];
    if (in->busy[2] > busiest) busiest = in->busy[2];

    if (in->dark) {
        const bool enteringDark = !st->wasDark;
        st->wasDark = true;
        // Screen off: drop to lowest safe LUT OPP unless heavy background load (>= 75% busy) asks for mid-tier.
        const unsigned want = (busiest >= 750u) ? pdx_l3_pick_for_pm(khz, count, 500u) : 0u;
        if (want < st->cur) {
            if (enteringDark || want == 0u) {
                st->cur = want;
                st->downHold = 0u;
                ++st->downCount;
                ++st->sleepDrops;
                return true;
            }
            if (++st->downHold >= kPdxL3DownHoldTicks) {
                st->cur = want;
                st->downHold = 0u;
                ++st->downCount;
                return true;
            }
            return false;
        }
        if (want > st->cur) {
            st->cur = want;
            st->downHold = 0u;
            ++st->upCount;
            return true;
        }
        st->downHold = 0u;
        return false;
    }

    // Awake: immediate snap-to-max on screen wake transition so lockscreen/home wake is lag-free.
    if (st->wasDark) {
        st->wasDark = false;
        st->downHold = 0u;
        ++st->wakeBoosts;
        if (st->cur != top) {
            st->cur = top;
            ++st->upCount;
            return true;
        }
        return false;
    }

    unsigned want = top;
    const uint32_t pTopRatio = (in->domRatioPm[1] > in->domRatioPm[2]) ? in->domRatioPm[1] : in->domRatioPm[2];
    if (!in->boost && !in->rboost && busiest < 750u && pTopRatio < 850u) {
        uint32_t wantPm = (busiest * 125u) / 100u;
        if (in->busy[1] >= 150u && in->domRatioPm[1] > wantPm) wantPm = in->domRatioPm[1];
        if (in->busy[2] >= 150u && in->domRatioPm[2] > wantPm) wantPm = in->domRatioPm[2];
        if (in->framing) {
            const uint32_t fPm = (in->framePct > 100u ? 100u : in->framePct) * 10u;
            if (fPm > wantPm) wantPm = fPm;
        }
        if (wantPm > 1000u) wantPm = 1000u;
        want = pdx_l3_pick_for_pm(khz, count, wantPm);
    }

    if (want > st->cur) {
        st->cur = want;
        st->downHold = 0u;
        ++st->upCount;
        return true;
    }
    if (want < st->cur) {
        if (++st->downHold >= kPdxL3DownHoldTicks) {
            const unsigned next = (st->cur > want + 1u) ? (st->cur - 1u) : want;
            st->cur = next;
            st->downHold = 0u;
            ++st->downCount;
            return true;
        }
        return false;
    }
    st->downHold = 0u;
    return false;
}

struct PdxFreqRetryState {
    uint32_t attempts;
    uint32_t maxAttempts;
    bool     done;
};

static inline bool pdx_freq_retry_step(PdxFreqRetryState *r, bool nowReady) {
    if (!r || r->done) return false;
    if (nowReady) {
        r->done = true;
        return false;
    }
    if (r->attempts >= r->maxAttempts) {
        return false;
    }
    ++r->attempts;
    return r->attempts < r->maxAttempts;
}
