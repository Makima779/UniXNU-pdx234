// SPDX-License-Identifier: BSD-2-Clause-Patent
// Offline host unit tests for PDX234 NM-R79 (Clang 21 -O2 + ASan/UBSan/LSan).
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "PdxAutoSleepCore.h"
#include "SonyOledPolicy.h"

static uint32_t g_checks = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        return 1; \
    } \
    ++g_checks; \
} while (0)

struct SimModel {
    uint32_t autolock_en = 1;
    uint32_t policy_en = 1;
    int32_t stage = 4;
    bool disp_sleeping = false;
    int32_t hw_level = 3199;
    uint32_t last_nonzero = 3199;
    uint32_t sleep_requested = 0;
    bool pending_write = false;
    uint32_t pending_goal = 0;
    uint32_t pending_delay_us = 0;
    uint32_t suppressed_cnt = 0;
    uint32_t sleep_off_cnt = 0;
    uint32_t wake_restore_cnt = 0;

    void set_explicit_bl(uint32_t lvl) {
        if (lvl > SONY_OLED_MAX_LEVEL) lvl = SONY_OLED_MAX_LEVEL;
        if (lvl > 0) last_nonzero = lvl;
        pending_write = true;
        pending_goal = lvl;
        pending_delay_us = 1;
    }

    void flush_hw() {
        if (!pending_write) return;
        hw_level = (int32_t)pending_goal;
        pending_write = false;
    }

    void set_property(unsigned key, uint32_t goal) {
        PdxBacklightDecision d = pdx_bl_decide_property(
            autolock_en, disp_sleeping, policy_en, key, goal, SONY_OLED_MAX_LEVEL);
        if (!d.apply) {
            if (d.suppress_sleeping) ++suppressed_cnt;
            return;
        }
        if (d.save_last_nonzero) last_nonzero = goal > SONY_OLED_MAX_LEVEL ? SONY_OLED_MAX_LEVEL : goal;
        pending_write = true;
        pending_goal = goal > SONY_OLED_MAX_LEVEL ? SONY_OLED_MAX_LEVEL : goal;
        pending_delay_us = d.delay_us;
    }

    void on_display_sleep() {
        disp_sleeping = true;
        if (pdx_bl_should_sleep_off(autolock_en, stage)) {
            sleep_requested = 1;
            ++sleep_off_cnt;
            pending_write = true;
            pending_goal = 0;
            pending_delay_us = 1;
        }
    }

    void on_display_wake(bool clear_sleeping) {
        if (clear_sleeping) disp_sleeping = false;
        uint32_t was_sleep = sleep_requested;
        sleep_requested = 0;
        uint32_t out = 0;
        if (pdx_bl_decide_wake_restore(stage, hw_level, was_sleep, last_nonzero, 1600, SONY_OLED_MAX_LEVEL, &out)) {
            ++wake_restore_cnt;
            set_explicit_bl(out);
        }
    }
};

int main(void) {
    // 1. Direct unit tests for pdx_bl_decide_property
    {
        // Normal awake brightness-nits > 0 keeps NM-R35 30 ms anti-flicker delay
        PdxBacklightDecision d = pdx_bl_decide_property(1, false, 1, 0, 1600, 4095);
        CHECK(d.apply && !d.suppress_sleeping && d.save_last_nonzero && d.delay_us == 30000u);

        // Awake brightness-nits == 0 MUST NOT wait 30 ms when autolock_en=1
        d = pdx_bl_decide_property(1, false, 1, 0, 0, 4095);
        CHECK(d.apply && !d.suppress_sleeping && !d.save_last_nonzero && d.delay_us == 1u);

        // Rollback mode (autolock_en=0) preserves exact pre-R79 30 ms delay for key=0 goal=0
        d = pdx_bl_decide_property(0, false, 1, 0, 0, 4095);
        CHECK(d.apply && !d.suppress_sleeping && !d.save_last_nonzero && d.delay_us == 30000u);

        // While sleeping (autolock_en=1), stale trailing key=1 goal=1600 MUST be suppressed
        d = pdx_bl_decide_property(1, true, 1, 1, 1600, 4095);
        CHECK(!d.apply && d.suppress_sleeping && !d.save_last_nonzero && d.delay_us == 0u);

        // While sleeping (autolock_en=1), key=0 goal=0 is still accepted immediately
        d = pdx_bl_decide_property(1, true, 1, 0, 0, 4095);
        CHECK(d.apply && !d.suppress_sleeping && !d.save_last_nonzero && d.delay_us == 1u);

        // Rollback mode (autolock_en=0) does NOT suppress writes while sleeping
        d = pdx_bl_decide_property(0, true, 1, 1, 1600, 4095);
        CHECK(d.apply && !d.suppress_sleeping && d.save_last_nonzero && d.delay_us == 1u);

        // Clamping > max_level
        d = pdx_bl_decide_property(1, false, 1, 1, 99999, 4095);
        CHECK(d.apply && d.save_last_nonzero && d.delay_us == 1u);
    }

    // 2. Direct unit tests for pdx_bl_should_sleep_off & pdx_bl_decide_wake_restore
    {
        CHECK(!pdx_bl_should_sleep_off(0, 4));
        CHECK(!pdx_bl_should_sleep_off(1, 2));
        CHECK(pdx_bl_should_sleep_off(1, 3));
        CHECK(pdx_bl_should_sleep_off(1, 4));

        uint32_t out = 0;
        CHECK(!pdx_bl_decide_wake_restore(4, 1600, 0, 1600, 1500, 4095, &out));
        CHECK(!pdx_bl_decide_wake_restore(2, 0, 1, 1600, 1500, 4095, &out));
        CHECK(!pdx_bl_decide_wake_restore(4, 0, 1, 1600, 1500, 4095, nullptr));

        // Normal wake from level=0
        CHECK(pdx_bl_decide_wake_restore(4, 0, 1, 1600, 1500, 4095, &out));
        CHECK(out == 1600u);

        // Race: sleep_requested=1 while hw write to 0 is still in flight (hw_level=1600)
        CHECK(pdx_bl_decide_wake_restore(4, 1600, 1, 1600, 1500, 4095, &out));
        CHECK(out == 1600u);

        // Fallback chain when last_nonzero == 0
        CHECK(pdx_bl_decide_wake_restore(4, 0, 1, 0, 1234, 4095, &out));
        CHECK(out == 1234u);
        CHECK(pdx_bl_decide_wake_restore(4, 0, 1, 0, 0, 4095, &out));
        CHECK(out == 1500u);
        CHECK(pdx_bl_decide_wake_restore(4, 0, 1, 99999, 0, 4095, &out));
        CHECK(out == 4095u);
    }

    // 3. Flag parsing tests (/var/tmp/pdx_autolock_state)
    {
        CHECK(pdx_autolock_flag_enabled(false, 0));
        CHECK(pdx_autolock_flag_enabled(false, '0'));
        CHECK(!pdx_autolock_flag_enabled(true, '0'));
        CHECK(pdx_autolock_flag_enabled(true, '1'));
        CHECK(pdx_autolock_flag_enabled(true, '\n'));
    }

    // 4. SonyOledPolicy DBV(0) == 0 & non-zero DBV >= 4
    {
        CHECK(sony_oled_sdr_dbv(0) == 0);
        CHECK(sony_oled_sdr_dbv(1) == 4);
        CHECK(sony_oled_sdr_dbv(1600) > 0);
    }

    // 5. End-to-end replay of Stage 0 observed bug (Sleep #1 trailing 1600 + Sleep #2 silent CB + Wake)
    {
        SimModel m;
        // Boot BL 1, then CB sets 1600, then BL 1
        m.set_explicit_bl(1); m.flush_hw();
        CHECK(m.hw_level == 1);
        m.set_property(1, 1600); m.flush_hw();
        CHECK(m.hw_level == 1600 && m.last_nonzero == 1600);

        // Idle dim (awake)
        m.set_property(1, 320); m.flush_hw();
        CHECK(m.hw_level == 320);

        // Sleep #1: CB sends nits=0, blank swap happens, then 5.6ms later trailing brightness=1600 arrives
        m.set_property(0, 0);
        CHECK(m.pending_delay_us == 1u);
        m.on_display_sleep();
        m.set_property(1, 1600); // stale flush AFTER display sleep!
        CHECK(m.suppressed_cnt == 1u);
        m.flush_hw();
        CHECK(m.hw_level == 0 && sony_oled_sdr_dbv((uint32_t)m.hw_level) == 0);

        // PWR wake #1 (button fires before first non-blank frame, then non-blank frame clears sleeping)
        m.on_display_wake(false);
        m.flush_hw();
        CHECK(m.hw_level == 320 && sony_oled_sdr_dbv((uint32_t)m.hw_level) > 0);
        m.on_display_wake(true); // second idempotent wake on non-blank swap
        CHECK(m.wake_restore_cnt == 1u);

        // Sleep #2: CoreBrightness sends NOTHING (Factor stuck at 0), ONLY blank swap arrives
        m.on_display_sleep();
        m.flush_hw();
        CHECK(m.hw_level == 0 && sony_oled_sdr_dbv((uint32_t)m.hw_level) == 0);

        // Wake #2
        m.on_display_wake(false);
        m.on_display_wake(true);
        m.flush_hw();
        CHECK(m.hw_level == 320);

        // Boot transition rapid sleep -> wake race BEFORE hw_level finishes writing 0
        m.on_display_sleep();
        CHECK(m.hw_level == 320 && m.sleep_requested == 1u && m.pending_goal == 0u);
        m.on_display_wake(true); // arrives before 0 write finishes!
        m.flush_hw();
        CHECK(m.hw_level == 320); // MUST NOT stay black!
    }

    // 6. Randomized stress (2000 cycles of sleep/wake/dim/BL1/stale-CB/rollback)
    {
        SimModel m;
        uint32_t rng = 0x52373901u;
        auto next_u32 = [&]() {
            rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
            return rng;
        };
        for (int i = 0; i < 2000; ++i) {
            uint32_t op = next_u32() % 6u;
            if (op == 0) {
                m.on_display_sleep();
                if (next_u32() & 1u) m.set_property(1, 1 + (next_u32() % 4095u)); // stale write during sleep
                m.flush_hw();
                CHECK(m.disp_sleeping && m.hw_level == 0);
            } else if (op == 1) {
                m.on_display_wake(false);
                if (next_u32() & 1u) m.flush_hw();
                m.on_display_wake(true);
                m.flush_hw();
                CHECK(!m.disp_sleeping && m.hw_level > 0);
            } else if (op == 2) {
                if (!m.disp_sleeping) {
                    m.set_property(next_u32() & 1u, 1 + (next_u32() % 4095u));
                    m.flush_hw();
                    CHECK(m.hw_level > 0);
                }
            } else if (op == 3) {
                if (!m.disp_sleeping) {
                    m.set_explicit_bl(1);
                    m.flush_hw();
                    CHECK(m.hw_level == 1);
                }
            } else if (op == 4) {
                // Rapid sleep -> wake before hw flush
                m.on_display_sleep();
                m.on_display_wake(true);
                m.flush_hw();
                CHECK(!m.disp_sleeping && m.hw_level > 0);
            } else {
                // Ensure awake non-zero remains invariant
                if (!m.disp_sleeping) CHECK(m.hw_level > 0);
                else CHECK(m.hw_level == 0);
            }
        }
    }

    printf("ALL PASS (%u checks)\n", g_checks);
    return 0;
}
