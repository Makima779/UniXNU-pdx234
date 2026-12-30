// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stdint.h>

struct PdxWake {
    uint32_t epoch;
    unsigned snapshot() const { return __atomic_load_n(&epoch,__ATOMIC_ACQUIRE); }
    void signal() { __atomic_add_fetch(&epoch,1u,__ATOMIC_RELEASE); }
    bool interrupted(bool serve, unsigned seen) const { return serve && seen != snapshot(); }
};

// Count only periods positively written by the mixer. Never classify missing IO,
// the voice path or nonzero (including +/-1 LSB) PCM as a stuck silent stream.
struct PdxIdle {
    static constexpr unsigned limit = 1200; // 12 s at 10 ms/period
    unsigned zeros;
    bool parked;
    uint64_t parkedMs;
    uint64_t cursor;
    // NM-DAILY-G M6: look for new sound every 10 ms for 5 s, then every 50 ms (a resident client stays parked for hours).
    unsigned scanMs(uint64_t nowMs) const { return nowMs-parkedMs < 5000 ? 10u : 50u; }
    static bool nonzero(const volatile int16_t *p, unsigned n) {
        for (unsigned i=0; i<n; ++i) if (p[i]) return true;
        return false;
    }
    void observe(bool eligible, const int16_t *p, unsigned n) {
        if (!eligible || nonzero(p,n)) zeros = 0;
        else if (zeros < limit) ++zeros;
    }
    // Follow only committed, future frames. Preserve every sample for a restart.
    bool pending(const volatile int16_t *ring, unsigned frames, uint64_t now, uint64_t end) {
        if (end <= now) return false;
        if (end-now > frames || cursor > end) return true;
        if (cursor < now) cursor = now;
        while (cursor < end) {
            unsigned at = (unsigned)(cursor % frames);
            unsigned n = frames-at;
            if (end-cursor < n) n = (unsigned)(end-cursor);
            if (nonzero(ring+2*at,2*n)) return true;
            cursor += n;
        }
        return false;
    }
};
