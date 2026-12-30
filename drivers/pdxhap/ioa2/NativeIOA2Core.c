// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure-C, integer-only (GPR-only, zero XNU headers) core math and state machines
// for NativeIOA2Audio. Compiled into both the kernel driver and host unit tests.

#include "NativeIOA2Core.h"

enum {
    kNativeIOA2MaxChannels = 8u,
    kNativeIOA2MaxNoiseFloor = 32767u,
    kNativeIOA2MaxSlewExtra = NATIVE_IOA2_RING_FRAMES * 4u,
};

// Exact linear-in-dB 10^((-36 + 0.36 * v) / 20) * 32768 for v = 0..100 (0 = mute, 100 = 32768).
static const uint16_t kLinearDbQ15[101] = {
       0,   541,   564,   588,   613,   639,   666,   694,   724,   754,
     786,   819,   854,   890,   928,   967,  1008,  1051,  1095,  1141,
    1190,  1240,  1293,  1347,  1404,  1464,  1526,  1590,  1657,  1728,
    1801,  1877,  1956,  2039,  2125,  2215,  2309,  2407,  2509,  2615,
    2726,  2841,  2961,  3086,  3217,  3353,  3495,  3643,  3797,  3958,
    4125,  4300,  4482,  4671,  4869,  5075,  5290,  5514,  5747,  5990,
    6244,  6508,  6783,  7070,  7370,  7682,  8007,  8345,  8699,  9067,
    9450,  9850, 10267, 10702, 11154, 11627, 12119, 12631, 13166, 13723,
   14304, 14909, 15540, 16198, 16883, 17597, 18342, 19118, 19927, 20771,
   21650, 22566, 23521, 24516, 25553, 26635, 27762, 28937, 30161, 31438,
   32768
};

uint32_t native_ioa2_volume_q15(uint32_t vol_0_100) {
    if (vol_0_100 >= 100u) return 32768u;
    return kLinearDbQ15[vol_0_100];
}

void native_ioa2_config_init_defaults(struct NativeIOA2Config *cfg) {
    if (!cfg) return;
    struct NativeIOA2Config def = {
        .initial_route = NATIVE_IOA2_ROUTE_SPEAKER,
        .endpoint_mask = NATIVE_IOA2_EP_ALL,
        .speaker_channels = 2u,
        .receiver_channels = 1u,
        .mic_channels = 1u,
        .out_latency_frames = NATIVE_IOA2_DEFAULT_OUT_LATENCY_FRAMES,
        .out_safety_frames = NATIVE_IOA2_DEFAULT_OUT_SAFETY_FRAMES,
        .in_latency_frames = NATIVE_IOA2_DEFAULT_IN_LATENCY_FRAMES,
        .in_safety_frames = NATIVE_IOA2_DEFAULT_IN_SAFETY_FRAMES,
        .enable_zts_slew = 0u,
        .zts_slew_cum_extra = { 0u, 0u, 0u },
        .enable_actuator = false,
        .actuator_latency_frames = NATIVE_IOA2_DEFAULT_ACTUATOR_LATENCY_FRAMES,
        .actuator_safety_frames = NATIVE_IOA2_DEFAULT_ACTUATOR_SAFETY_FRAMES,
        .actuator_bucket_frames = NATIVE_IOA2_DEFAULT_ACTUATOR_BUCKET_FRAMES,
        .actuator_noise_floor = NATIVE_IOA2_DEFAULT_ACTUATOR_NOISE_FLOOR,
        .actuator_ops = NULL,
        .manufacturer = "Apple",
        .service_counters = NULL,
        .on_endpoint_active = NULL,
        .on_endpoint_active_ctx = NULL,
        .publish_ahs_ready = false,
    };
    *cfg = def;
}

bool native_ioa2_actuator_config_normalize(const struct NativeIOA2Config *in,
                                           struct NativeIOA2Config *out) {
    if (!in || !out) return false;
    if (!in->enable_actuator || !in->actuator_ops || !in->actuator_ops->start) {
        return false;
    }
    native_ioa2_config_init_defaults(out);
    out->endpoint_mask = NATIVE_IOA2_EP_ACTUATOR;
    out->initial_route = NATIVE_IOA2_ROUTE_NONE;

    if (in->enable_zts_slew) return false; // PDX actuator uses timer timestamps only.

    if (in->actuator_latency_frames != 0u) out->actuator_latency_frames = in->actuator_latency_frames;
    if (in->actuator_safety_frames != 0u) out->actuator_safety_frames = in->actuator_safety_frames;
    if (in->actuator_bucket_frames != 0u) out->actuator_bucket_frames = in->actuator_bucket_frames;
    if (in->actuator_noise_floor != 0u) {
        if (in->actuator_noise_floor > kNativeIOA2MaxNoiseFloor) return false;
        out->actuator_noise_floor = in->actuator_noise_floor;
    }

    out->enable_actuator = true;
    out->actuator_ops = in->actuator_ops;
    if (in->manufacturer && in->manufacturer[0] != '\0') {
        out->manufacturer = in->manufacturer;
    }
    out->service_counters = in->service_counters;
    out->on_endpoint_active = in->on_endpoint_active;
    out->on_endpoint_active_ctx = in->on_endpoint_active_ctx;
    out->publish_ahs_ready = in->publish_ahs_ready;
    return true;
}

bool native_ioa2_actuator_config_from_ops(const struct NativeIOA2ActuatorOps *ops,
                                          bool publish_ahs_ready,
                                          const char *manufacturer,
                                          struct NativeIOA2Config *out) {
    if (!ops || !ops->start || !out) return false;
    struct NativeIOA2Config cfg;
    native_ioa2_config_init_defaults(&cfg);
    cfg.endpoint_mask = NATIVE_IOA2_EP_ACTUATOR;
    cfg.enable_actuator = true;
    cfg.actuator_ops = ops;
    cfg.publish_ahs_ready = publish_ahs_ready;
    cfg.manufacturer = manufacturer;
    return native_ioa2_actuator_config_normalize(&cfg, out);
}

void native_ioa2_publish_state_reset(struct NativeIOA2PublishState *st) {
    if (!st) return;
    st->audio_published = false;
    st->actuator_published = false;
    st->ahs_notifier_published = false;
    st->audio_endpoint_mask = 0u;
}

bool native_ioa2_publish_plan_actuator(const struct NativeIOA2PublishState *st,
                                       bool publish_ahs_ready,
                                       struct NativeIOA2ActuatorPublishPlan *plan) {
    if (!st || !plan) return false;
    plan->create_actuator = !st->actuator_published;
    plan->create_ahs_notifier = publish_ahs_ready && !st->ahs_notifier_published;
    return true;
}

void native_ioa2_publish_commit_actuator(struct NativeIOA2PublishState *st,
                                         bool actuator_created,
                                         bool ahs_created) {
    if (!st) return;
    if (actuator_created) st->actuator_published = true;
    if (ahs_created) st->ahs_notifier_published = true;
}

bool native_ioa2_publish_is_tick_active(const struct NativeIOA2PublishState *st,
                                        bool withdrawn) {
    if (!st || withdrawn) return false;
    return st->audio_published || st->actuator_published;
}

static uint64_t gcd64(uint64_t a, uint64_t b) {
    while (b != 0u) {
        const uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a ? a : 1u;
}

bool native_ioa2_timebase_init(uint32_t rate_hz, uint32_t tb_numer, uint32_t tb_denom,
                               struct NativeIOA2Timebase *out) {
    if (!rate_hz || !tb_numer || !tb_denom || !out) return false;
    const uint64_t num = UINT64_C(1000000000) * (uint64_t)tb_denom;
    const uint64_t den = (uint64_t)rate_hz * (uint64_t)tb_numer;
    const uint64_t g = gcd64(num, den);
    out->ticks_num = num / g;
    out->ticks_den = den / g;
    return out->ticks_num != 0u && out->ticks_den != 0u;
}

// Overflow-safe (a * b) / c without 128-bit division helpers (__udivti3 is absent in XNU).
static uint64_t muldiv64_floor(uint64_t a, uint64_t b, uint64_t c) {
    if (c == 0u || a == 0u || b == 0u) return 0u;
    const uint64_t q = a / c;
    const uint64_t r = a % c;
    uint64_t rem_q = 0u;
    if (r <= UINT64_MAX / b) {
        rem_q = (r * b) / c;
    } else {
        // Long multiplication mod c (only reached for extreme unreduced ratios).
        uint64_t acc = 0u;
        uint64_t cur = r % c;
        uint64_t mult = b;
        while (mult != 0u) {
            if ((mult & 1u) != 0u) {
                if (acc >= c - cur) {
                    acc -= (c - cur);
                    ++rem_q;
                } else {
                    acc += cur;
                }
            }
            mult >>= 1u;
            if (mult != 0u) {
                if (cur >= c - cur) {
                    cur -= (c - cur);
                    rem_q += mult;
                } else {
                    cur <<= 1u;
                }
            }
        }
    }
    return q * b + rem_q;
}

uint64_t native_ioa2_ticks_to_frames(uint64_t ticks, const struct NativeIOA2Timebase *tb) {
    if (!tb || !tb->ticks_num || !tb->ticks_den) return 0u;
    return muldiv64_floor(ticks, tb->ticks_den, tb->ticks_num);
}

uint64_t native_ioa2_frames_to_ticks(uint64_t frames, const struct NativeIOA2Timebase *tb) {
    if (!tb || !tb->ticks_num || !tb->ticks_den) return 0u;
    return muldiv64_floor(frames, tb->ticks_num, tb->ticks_den);
}

void native_ioa2_clock_reset(struct NativeIOA2ClockState *st, uint64_t now_host) {
    if (!st) return;
    st->anchor_host = now_host;
    st->wrap_count = 0u;
    st->last_status_host = now_host;
    st->prev_dma_frames = 0u;
    st->prev_dma_host = now_host;
    st->last_dma_host = 0u;
    st->dma_active = false;
    st->dma_raw_base = 0u;
    st->dma_eff_base = 0u;
    st->dma_needs_resync = false;
}

bool native_ioa2_clock_tick(struct NativeIOA2ClockState *st,
                            const struct NativeIOA2Timebase *tb,
                            const struct NativeIOA2Slew *slew,
                            uint64_t now_host,
                            uint64_t *out_sample_time, uint64_t *out_host_time) {
    if (!st || !tb || !out_sample_time || !out_host_time) return false;
    if (now_host <= st->anchor_host) return false;

    const uint64_t elapsed_frames = native_ioa2_ticks_to_frames(now_host - st->anchor_host, tb);
    const uint64_t max_wraps = (UINT64_MAX / NATIVE_IOA2_RING_FRAMES) - 4u;
    // PDX actuator uses a timer, no audio DMA or slew. O(1) after long sleep.
    if (slew && slew->enabled) return false;
    uint64_t wraps = elapsed_frames / NATIVE_IOA2_RING_FRAMES;
    if (wraps > max_wraps) return false;
    if (wraps <= st->wrap_count) return false;

    st->wrap_count = wraps;
    const uint64_t sample_time = wraps * (uint64_t)NATIVE_IOA2_RING_FRAMES;
    const uint64_t hw_frames = sample_time;
    uint64_t host_time = st->anchor_host + native_ioa2_frames_to_ticks(hw_frames, tb);
    if (host_time > now_host) host_time = now_host;
    if (host_time <= st->last_status_host) host_time = st->last_status_host + 1u;
    st->last_status_host = host_time;
    st->dma_active = false;
    st->dma_needs_resync = true;
    *out_sample_time = sample_time;
    *out_host_time = host_time;
    return true;
}

void native_ioa2_actuator_reset(struct NativeIOA2ActuatorState *st) {
    if (!st) return;
    st->read_pos = 0u;
    st->bucket_frames = 0u;
    st->bucket_peak = 0u;
    st->trailing = false;
}

uint32_t native_ioa2_actuator_consume(struct NativeIOA2ActuatorState *st,
                                      int16_t *ring, uint32_t ring_frames,
                                      uint64_t target_pos,
                                      uint32_t bucket_len, uint32_t noise_floor,
                                      uint8_t *emit_buf, uint32_t emit_cap,
                                      uint32_t *out_envelopes,
                                      uint32_t *out_max_peak) {
    if (!st || !ring || ring_frames == 0u || (ring_frames & (ring_frames - 1u)) != 0u ||
        bucket_len == 0u) {
        return 0u;
    }
    if (target_pos <= st->read_pos) return 0u;
    if (target_pos - st->read_pos > ring_frames) {
        st->read_pos = target_pos - ring_frames;
        st->bucket_frames = 0u;
        st->bucket_peak = 0u;
    }

    uint32_t emit_count = 0u;
    uint32_t envelopes = 0u;
    uint32_t max_peak = out_max_peak ? *out_max_peak : 0u;
    const uint32_t mask = ring_frames - 1u;

    while (st->read_pos < target_pos) {
        const uint32_t slot = (uint32_t)(st->read_pos & mask);
        const int16_t sample = ring[slot];
        ring[slot] = 0;
        ++st->read_pos;

        const uint32_t mag = sample < 0
                                 ? (uint32_t)(-(int32_t)sample)
                                 : (uint32_t)sample;
        if (mag > st->bucket_peak) st->bucket_peak = mag;
        if (++st->bucket_frames >= bucket_len) {
            if (st->bucket_peak > max_peak) {
                max_peak = st->bucket_peak;
            }
            uint8_t amp = 0u;
            if (st->bucket_peak >= noise_floor) {
                amp = st->bucket_peak >= 32767u
                          ? 127u
                          : (uint8_t)((st->bucket_peak * 127u + 16384u) / 32767u);
                if (amp == 0u) amp = 1u;
            }
            if (amp > 0u) {
                if (emit_buf && emit_count < emit_cap) emit_buf[emit_count++] = amp;
                st->trailing = true;
                ++envelopes;
            } else if (st->trailing) {
                if (emit_buf && emit_count < emit_cap) emit_buf[emit_count++] = 0u;
                st->trailing = false;
            }
            st->bucket_frames = 0u;
            st->bucket_peak = 0u;
        }
    }

    if (out_envelopes) *out_envelopes = envelopes;
    if (out_max_peak) *out_max_peak = max_peak;
    return emit_count;
}
