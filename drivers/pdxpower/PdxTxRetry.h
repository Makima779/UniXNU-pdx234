// SPDX-License-Identifier: BSD-2-Clause-Patent
// NM-DAILY-G P1: one TX completion later than 500 ms used to latch netAbort until reboot. Pure logic, host-tested.
// Ring the TX doorbell again every 500 ms (same write pointer, no descriptor is touched) and give up only after
// 30 s without any completion.
#pragma once
#include <stdint.h>

struct PdxTxRetry {
    static constexpr unsigned kTries = 60;
    uint64_t slot;                       // completion index the current stall is waiting for
    unsigned tries;                      // rings in the current stall, 0 = no stall
    unsigned stalls, rings, recovered, longest;
    // The oldest TX is late. true: ring again and restart its clock. false: give up.
    bool late(uint64_t done) {
        if (!tries || slot != done) {
            if (tries) ++recovered;      // the previous one did complete in between
            slot = done; tries = 0; ++stalls;
        }
        if (tries >= kTries) return false;
        ++tries; ++rings;
        if (tries > longest) longest = tries;
        return true;
    }
    void progress(uint64_t done) {
        if (tries && slot != done) {tries = 0; ++recovered;}
    }
};
