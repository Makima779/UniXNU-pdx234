/* SPDX-License-Identifier: BSD-2-Clause-Patent
 * PDX234 NM-R79: OLED backlight <-> display sleep/wake arbitration core.
 * Pure integer logic shared by SonyOledBacklight.cpp and offline host tests.
 */
#ifndef PDX_AUTOSLEEP_CORE_H
#define PDX_AUTOSLEEP_CORE_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct PdxBacklightDecision {
    bool apply;             /* true -> queue hardware write */
    bool suppress_sleeping; /* true -> dropped because display is asleep */
    bool save_last_nonzero; /* true -> update gLastNonZeroLevel = goal */
    uint32_t delay_us;      /* request timer delay: 1 us or 30000 us */
} PdxBacklightDecision;

/* Decide how SonyOledBacklight::setProperties handles an incoming CoreBrightness write.
 *   autolock_en:  runtime switch (default 1; 0 reverts to exact pre-R79 behavior)
 *   disp_sleep:   native_legacy_display_sleeping != 0
 *   policy_en:    native_sony_oled_policy != 0 (NM-R35 anti-flicker delay for key==0)
 *   key:          0 = "brightness-nits", 1 = "brightness"
 *   goal:         target level [0..max_level]
 */
static inline PdxBacklightDecision pdx_bl_decide_property(
    uint32_t autolock_en,
    bool disp_sleep,
    uint32_t policy_en,
    unsigned key,
    uint32_t goal,
    uint32_t max_level)
{
    PdxBacklightDecision d = { true, false, false, 1u };
    if (goal > max_level) goal = max_level;

    if (autolock_en != 0u) {
        if (disp_sleep && goal > 0u) {
            /* Display is already blanked/asleep: drop stale non-zero CoreBrightness
             * writes (e.g., SyncDBV ramp flush arriving 5 ms after blank) so OLED stays DBV=0. */
            d.apply = false;
            d.suppress_sleeping = true;
            d.save_last_nonzero = false;
            d.delay_us = 0u;
            return d;
        }
        d.save_last_nonzero = (goal > 0u);
        /* Never delay goal==0 by 30 ms (otherwise a trailing key==1 overwrites screen-off!). */
        d.delay_us = (key == 0u && policy_en != 0u && goal > 0u) ? 30000u : 1u;
        return d;
    }

    /* Rollback mode (autolock_en == 0): exact pre-R79 behavior. */
    d.save_last_nonzero = (goal > 0u);
    d.delay_us = (key == 0u && policy_en != 0u) ? 30000u : 1u;
    return d;
}

/* Decide whether native_sony_oled_on_display_sleep() should force level=0 immediately. */
static inline bool pdx_bl_should_sleep_off(uint32_t autolock_en, int32_t stage) {
    return (autolock_en != 0u) && (stage >= 3);
}

/* Decide whether native_sony_oled_on_display_wake() should restore non-zero level,
 * and compute the restored level (race-free when a sleep-off write is still in flight).
 */
static inline bool pdx_bl_decide_wake_restore(
    int32_t stage,
    int32_t current_level,
    uint32_t was_sleep_requested,
    uint32_t last_nonzero,
    uint32_t fallback_dbv_level,
    uint32_t max_level,
    uint32_t *out_level)
{
    if (!out_level || stage < 3) return false;
    if (current_level > 0 && was_sleep_requested == 0u) return false;
    uint32_t restore = last_nonzero;
    if (restore == 0u) restore = fallback_dbv_level;
    if (restore == 0u) restore = 1500u;
    if (restore > max_level) restore = max_level;
    *out_level = restore;
    return true;
}

/* Parse 1-byte flag content from /var/tmp/pdx_autolock_state (absent -> enabled=1). */
static inline bool pdx_autolock_flag_enabled(bool file_present, uint8_t first_byte) {
    if (!file_present) return true;
    return first_byte != (uint8_t)'0';
}

#ifdef __cplusplus
}
#endif

#endif /* PDX_AUTOSLEEP_CORE_H */
