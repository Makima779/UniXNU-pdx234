// NM-IDLE-G: how often the four polling workers wake up. The first part is pure policy (host-tested).
// USB "IDLE 0" restores the NM-DAILY-G c2b cadence at run time, "IDLE 1" (default) uses the paces below.
#pragma once
#include <stdint.h>

enum {PdxIdleWifi, PdxIdleTouch, PdxIdleGov, PdxIdleCell, PdxIdleRows};
enum PdxWifiPhase {PdxWifiMoving, PdxWifiStable, PdxWifiOff};   // joining or scanning; up or idle; radio off

static constexpr uint64_t kPdxIdleLitMs = 3000;        // a wake request keeps everything fast this long
// Tap to wake: iOS turns the screen on from a touch report, so touch is never off in the dark. The controller holds its
// interrupt line low until the report is read; looking at that line every 20 ms misses no tap.
static constexpr unsigned kPdxTouchDarkMs = 20, kPdxTouchQuietPolls = 250;   // after 250 empty 2 ms polls in the dark
static inline bool pdx_touch_slow(bool dark, bool touching, unsigned *quiet) {
    if (!dark || touching) { *quiet = 0; return false; }
    if (*quiet < kPdxTouchQuietPolls) { ++*quiet; return false; }
    return true;
}

static inline bool pdx_idle_is_dark(bool enabled, bool sleeping, uint64_t now, uint64_t litUntil) {
    return enabled && sleeping && now >= litUntil;
}
// The caller also limits this by the driver's next timer. quietMs: time since the last traffic or driver work.
static inline unsigned pdx_wifi_pace_ms(bool enabled, bool dark, PdxWifiPhase phase, uint64_t quietMs) {
    if (!enabled) return 1;
    if (phase == PdxWifiOff) return quietMs >= 3000 ? 50 : 1;
    if (!dark || phase != PdxWifiStable || quietMs < 100) return 1;
    return quietMs < 1000 ? 10 : 20;
}
static inline unsigned pdx_gov_pace_ms(uint64_t busiestPerMille) { return busiestPerMille >= 500 ? 100 : 250; }
// With the event ring interrupt armed. A send in flight keeps the short wait: its 500 ms timeout is checked by the loop.
static inline unsigned pdx_cell_pace_ms(bool enabled, bool inFlight, bool running, bool ending) {
    return enabled && running && !inFlight && !ending ? 1000 : 32;
}

// Event ring interrupt breaker. Sixteen empty interrupts in a row used to turn it off for good however far apart they were,
// and a harmless race with the worker's own masking adds one now and then. Only a burst is a storm.
struct PdxIrqStorm {uint64_t first; uint32_t count, trips; uint64_t tripped;};
static constexpr uint32_t kPdxStormCount = 16;
static constexpr uint64_t kPdxStormWindowMs = 100;
static inline bool pdx_irq_storm(PdxIrqStorm *s, uint64_t nowMs) {   // interrupt context: one more empty interrupt
    if (!s->count || nowMs - s->first > kPdxStormWindowMs) { s->first = nowMs; s->count = 0; }
    if (++s->count < kPdxStormCount) return false;
    s->count = 0; ++s->trips; s->tripped = nowMs;
    return true;
}
static inline bool pdx_irq_storm_over(const PdxIrqStorm *s, uint64_t nowMs) {   // 10 s, 20 s ... 640 s after a trip
    const uint32_t n = s->trips ? s->trips - 1 : 0;
    return nowMs - s->tripped >= (10000ull << (n < 6 ? n : 6));
}

#ifndef PDX_IDLE_HOST
#include <mach/mach_time.h>
#include <kern/thread.h>
extern "C" {
extern volatile uint32_t native_idle_enable;
extern volatile uint32_t native_idle_event;
extern volatile uint64_t native_idle_lit_until;
extern volatile uint64_t native_idle_stat[PdxIdleRows][4];   // passes lit, passes dark, thread CPU (abs time), wake requests seen
extern volatile uint32_t native_legacy_display_sleeping;
extern uint64_t thread_get_runtime_self(void);
void pdx_idle_wake(void);
}
static inline bool pdxIdleDark() {
    return pdx_idle_is_dark(native_idle_enable != 0, native_legacy_display_sleeping != 0, mach_absolute_time(),
                            __atomic_load_n(&native_idle_lit_until, __ATOMIC_ACQUIRE));
}
static inline void pdxIdleNote(unsigned row) {   // one writer per row
    volatile uint64_t *s = native_idle_stat[row];
    const unsigned k = native_legacy_display_sleeping ? 1 : 0;
    s[k] = s[k] + 1;
    if (!((s[0] + s[1]) & 15u)) s[2] = thread_get_runtime_self();
}
// Sleeps up to ms while the screen stays dark.
static inline void pdxIdleDarkWait(unsigned row, unsigned ms) {
    assert_wait_timeout((event_t)&native_idle_event, THREAD_UNINT, ms, 1000 * NSEC_PER_USEC);
    if (!pdxIdleDark()) (void)clear_wait(current_thread(), THREAD_AWAKENED);
    else if (thread_block(THREAD_CONTINUE_NULL) == THREAD_AWAKENED) native_idle_stat[row][3] = native_idle_stat[row][3] + 1;
}
#endif
