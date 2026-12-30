// SPDX-License-Identifier: BSD-2-Clause-Patent
// NM-R81: Apple80211 LQM (EVENT_LQM_CHANGED = 39) wire layout & pure reporting policy.
// Verified directly against iOS 27.0.1 (24A446):
//   - IO80211.__dispatchlqmChangedEvent (@0x2867bcd64): requires len >= 0x250 (592 B), event 0x27 (39)
//   - wifid.__WiFiDeviceProcessRSSIEvent (@0x10002225c): RSSI -> SCALED_RSSI, >= 1.0 s throttle
//   - SpringBoard.__WiFiDeviceLinkQualityChanged (@0x224b29d18): SCALED_RSSI + RSSI -> 1..3 bars
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum : uint32_t {
  SHENG_WIFI_EV_LQM_CHANGED = 39u,
  SHENG_WIFI_LQM_EVENT_BYTES = 0x250u,
  SHENG_WIFI_RSSI_IOCTL_BYTES = 52u,
  SHENG_WIFI_RSSI_BOUNDS_BYTES = 16u,
  SHENG_WIFI_LINK_EVENT_BYTES = 32u,
};

enum : int32_t {
  SHENG_WIFI_RSSI_MIN_VALID = -127,
  SHENG_WIFI_RSSI_MAX_VALID = -1,
  SHENG_WIFI_RSSI_FALLBACK_DBM = -60,
  SHENG_WIFI_NOISE_DEFAULT_DBM = -95,
};

enum : uint64_t {
  SHENG_WIFI_LQM_MIN_INTERVAL_MS = 1500ull,   // strictly > wifid 1.0 s Too-frequent guard
  SHENG_WIFI_LQM_JOIN_FOLLOWUP_MS = 1600ull,  // confirm after DHCP / RSN settle
  SHENG_WIFI_LQM_PERIODIC_MS = 5000ull,       // match wifid 5 s default interval, prevents LQM Asystole
  SHENG_WIFI_LQM_WAKE_GAP_MS = 2500ull,       // detect sleep/wake jump in 1 Hz tick loop
};

enum : int32_t {
  SHENG_WIFI_LQM_RSSI_DELTA_DBM = 3,
};

// Exact 24A446 IO80211.__dispatchlqmChangedEvent (@0x2867bcd64) payload layout (592 bytes).
struct sheng_wifi_lqm_event27 {
  uint8_t  rssi_valid;           // 0x000: nonzero -> "RSSI" (kCFNumberSInt32Type @ +0x004)
  uint8_t  pad0[3];              // 0x001..0x003
  int32_t  rssi;                 // 0x004: dBm (clamped to [-127, -1])
  uint8_t  per_core_rssi_valid;  // 0x008: nonzero -> "PER_CORE_RSSI" [core0, core1]
  int8_t   rssi_core0;           // 0x009: signed dBm (!= -128 / 0x80)
  int8_t   rssi_core1;           // 0x00a: signed dBm (!= -128 / 0x80)
  uint8_t  snr_valid;            // 0x00b: nonzero -> "SNR" (kCFNumberSInt16Type @ +0x00c)
  int16_t  snr;                  // 0x00c: dB
  uint8_t  noise_valid;          // 0x00e: nonzero -> "NOISE" (kCFNumberSInt16Type @ +0x010)
  uint8_t  pad1;                 // 0x00f
  int16_t  noise;                // 0x010: dBm
  uint8_t  cca_valid;            // 0x012: nonzero -> "CCA" (kCFNumberSInt8Type @ +0x013)
  int8_t   cca;                  // 0x013: 0..100
  uint8_t  reserved0[0x50];      // 0x014..0x063
  uint32_t tx_fail;              // 0x064: "TXFAIL"
  uint32_t tx_retrans;           // 0x068: "TXRETRANS"
  uint32_t tx_frames;            // 0x06c: "TXFRAMES"
  uint32_t rx_retry_frames;      // 0x070: "RXRETRYFRMS"
  uint32_t rx_frames;            // 0x074: "RXFRAMES"
  uint32_t rx_beacon_frames;     // 0x078: "RXBEACONFRMS" (gated by +0x080)
  uint32_t rx_beacon_sched;      // 0x07c: "RXBEACONSCHED" (gated by +0x080)
  uint8_t  beacon_valid;         // 0x080
  uint8_t  tx_fw_valid;          // 0x081
  uint8_t  pad2[2];              // 0x082..0x083
  uint32_t tx_fw_fail;           // 0x084: "TXFWFAIL"
  uint32_t tx_fw_retrans;        // 0x088: "TXFWRETRANS"
  uint32_t tx_fw_frames;         // 0x08c: "TXFWFRAMES"
  uint32_t tx_rate;              // 0x090: "TXRATE" (kbps)
  uint32_t tx_fb_rate;           // 0x094: "TXFBRATE" (kbps)
  uint32_t rx_rate;              // 0x098: "RXRATE" (kbps)
  uint8_t  reserved1[0x104];     // 0x09c..0x19f
  uint8_t  per_core_noise_valid; // 0x1a0: nonzero -> "PER_CORE_NOISE" [core0, core1]
  uint8_t  pad3;                 // 0x1a1
  int8_t   noise_core0;          // 0x1a2
  int8_t   noise_core1;          // 0x1a3
  uint8_t  reserved2[0x88];      // 0x1a4..0x22b
  uint8_t  txrx_stats_present;   // 0x22c: nonzero -> emit "TXRX_STATS_VALID"
  uint8_t  txrx_stats_valid;     // 0x22d: nonzero -> kCFBooleanTrue, 0 -> kCFBooleanFalse
  uint8_t  pad4[2];              // 0x22e..0x22f
  int32_t  rx_errors_non_pri;    // 0x230: "RX_ERRORS_NON_PRIMARY_CHANNEL"
  uint8_t  reserved3[0x10];      // 0x234..0x243
  uint32_t channel;              // 0x244: nonzero -> "CHANNEL" + "CHANNEL_FLAGS"
  uint32_t channel_flags;        // 0x248: Apple80211 channel flags (band + width)
  uint32_t reserved4;            // 0x24c..0x24f
};

static_assert(sizeof(sheng_wifi_lqm_event27) == SHENG_WIFI_LQM_EVENT_BYTES, "24A446 LQM event size must be 0x250");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, rssi_valid) == 0x000, "LQM rssi_valid offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, rssi) == 0x004, "LQM rssi offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, per_core_rssi_valid) == 0x008, "LQM per_core_rssi_valid offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, rssi_core0) == 0x009, "LQM rssi_core0 offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, rssi_core1) == 0x00a, "LQM rssi_core1 offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, snr_valid) == 0x00b, "LQM snr_valid offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, snr) == 0x00c, "LQM snr offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, noise_valid) == 0x00e, "LQM noise_valid offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, noise) == 0x010, "LQM noise offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, cca_valid) == 0x012, "LQM cca_valid offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, cca) == 0x013, "LQM cca offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, tx_fail) == 0x064, "LQM tx_fail offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, tx_retrans) == 0x068, "LQM tx_retrans offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, tx_frames) == 0x06c, "LQM tx_frames offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, rx_retry_frames) == 0x070, "LQM rx_retry_frames offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, rx_frames) == 0x074, "LQM rx_frames offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, rx_beacon_frames) == 0x078, "LQM rx_beacon_frames offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, rx_beacon_sched) == 0x07c, "LQM rx_beacon_sched offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, beacon_valid) == 0x080, "LQM beacon_valid offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, tx_fw_valid) == 0x081, "LQM tx_fw_valid offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, tx_fw_fail) == 0x084, "LQM tx_fw_fail offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, tx_fw_retrans) == 0x088, "LQM tx_fw_retrans offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, tx_fw_frames) == 0x08c, "LQM tx_fw_frames offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, tx_rate) == 0x090, "LQM tx_rate offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, tx_fb_rate) == 0x094, "LQM tx_fb_rate offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, rx_rate) == 0x098, "LQM rx_rate offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, per_core_noise_valid) == 0x1a0, "LQM per_core_noise_valid offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, noise_core0) == 0x1a2, "LQM noise_core0 offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, noise_core1) == 0x1a3, "LQM noise_core1 offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, txrx_stats_present) == 0x22c, "LQM txrx_stats_present offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, txrx_stats_valid) == 0x22d, "LQM txrx_stats_valid offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, rx_errors_non_pri) == 0x230, "LQM rx_errors_non_pri offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, channel) == 0x244, "LQM channel offset");
static_assert(__builtin_offsetof(sheng_wifi_lqm_event27, channel_flags) == 0x248, "LQM channel_flags offset");

// Apple80211 GET RSSI / NOISE (ioctl 16 / 17) wire layout (52 bytes).
struct sheng_wifi_rssi_data {
  uint32_t version;
  uint32_t num_radios;
  uint32_t rssi_unit;
  int32_t  rssi_ctl[4];
  int32_t  rssi_ctl_agr;
  int32_t  rssi_ext[4];
  int32_t  rssi_ext_agr;
};
static_assert(sizeof(sheng_wifi_rssi_data) == SHENG_WIFI_RSSI_IOCTL_BYTES, "Apple80211 RSSI ioctl size");
static_assert(__builtin_offsetof(sheng_wifi_rssi_data, rssi_ctl_agr) == 28, "Apple80211 rssi_ctl_agr offset");

// Apple80211 GET RSSI_BOUNDS (ioctl 106) wire layout (16 bytes).
struct sheng_wifi_rssi_bounds_data {
  int32_t version;
  int32_t rssi_min;
  int32_t rssi_max;
  int32_t autojoin_floor;
};
static_assert(sizeof(sheng_wifi_rssi_bounds_data) == SHENG_WIFI_RSSI_BOUNDS_BYTES, "Apple80211 RSSI bounds size");

static inline bool sheng_wifi_lqm_valid_rssi(int32_t dbm) {
  return dbm >= SHENG_WIFI_RSSI_MIN_VALID && dbm <= SHENG_WIFI_RSSI_MAX_VALID;
}

static inline int32_t sheng_wifi_lqm_clamp_rssi(int32_t dbm) {
  if (dbm < SHENG_WIFI_RSSI_MIN_VALID) return SHENG_WIFI_RSSI_MIN_VALID;
  if (dbm > SHENG_WIFI_RSSI_MAX_VALID) return SHENG_WIFI_RSSI_MAX_VALID;
  return dbm;
}

// Resolve effective negative dBm when associated (never emit 0 dBm while link is UP).
static inline int32_t sheng_wifi_lqm_resolve_rssi(int32_t status_dbm, int32_t bss_dbm,
                                                  bool same_bssid, int32_t cached_dbm) {
  if (sheng_wifi_lqm_valid_rssi(status_dbm)) return status_dbm;
  if (sheng_wifi_lqm_valid_rssi(bss_dbm)) return bss_dbm;
  if (same_bssid && sheng_wifi_lqm_valid_rssi(cached_dbm)) return cached_dbm;
  return SHENG_WIFI_RSSI_FALLBACK_DBM;
}

// Exact integer equivalent of 24A446 wifid (0x100024ab8) + SpringBoard (0x224b78178):
//   x = rssi + 77.5; scaled = x / (2 * sqrt(x^2 + 450)) + 0.5;
//   bars = clamp(ceil(scaled * 3), 1, 3) when associated, 0 when invalid/disconnected.
// Algebraically:
//   scaled > 2/3  <=> x > +7.5  <=> rssi > -70 (for integer dBm: rssi >= -69 -> 3 bars;
//   note at rssi == -70, x == 7.5 so scaled == 2/3 exactly, ceilf(2.0f) == 2 bars)
//   scaled > 1/3  <=> x > -7.5  <=> rssi > -85 (integer dBm: rssi >= -84 -> 2 bars;
//   at rssi == -85, x == -7.5 so scaled == 1/3 exactly, ceilf(1.0f) == 1 bar).
static inline uint32_t sheng_wifi_lqm_rssi_to_bars(int32_t rssi_dbm) {
  if (!sheng_wifi_lqm_valid_rssi(rssi_dbm)) return 0u;
  if (rssi_dbm > -70) return 3u;
  if (rssi_dbm > -85) return 2u;
  return 1u;
}

struct sheng_wifi_lqm_sample {
  int32_t  rssi_dbm;
  int16_t  noise_dbm;
  uint32_t channel;
  uint32_t channel_flags;
  uint32_t tx_frames_delta;
  uint32_t rx_frames_delta;
  uint32_t tx_rate_kbps;
  uint32_t rx_rate_kbps;
  uint8_t  cca_pct;
};

static inline void sheng_wifi_lqm_fill(sheng_wifi_lqm_event27 &ev, const sheng_wifi_lqm_sample &in) {
  memset(&ev, 0, sizeof(ev));
  const int32_t rssi = sheng_wifi_lqm_clamp_rssi(in.rssi_dbm);
  const int16_t noise = (in.noise_dbm < 0 && in.noise_dbm >= -127) ? in.noise_dbm : static_cast<int16_t>(SHENG_WIFI_NOISE_DEFAULT_DBM);
  const int32_t snr_i32 = rssi > noise ? (rssi - noise) : 0;
  const int16_t snr = snr_i32 > 127 ? 127 : static_cast<int16_t>(snr_i32);

  ev.rssi_valid = 1;
  ev.rssi = rssi;
  ev.per_core_rssi_valid = 1;
  ev.rssi_core0 = static_cast<int8_t>(rssi);
  ev.rssi_core1 = static_cast<int8_t>(rssi);
  ev.snr_valid = 1;
  ev.snr = snr;
  ev.noise_valid = 1;
  ev.noise = noise;
  ev.cca_valid = 1;
  ev.cca = static_cast<int8_t>(in.cca_pct <= 100 ? in.cca_pct : 100);

  ev.tx_frames = in.tx_frames_delta;
  ev.rx_frames = in.rx_frames_delta;
  ev.tx_rate = in.tx_rate_kbps;
  ev.tx_fb_rate = in.tx_rate_kbps;
  ev.rx_rate = in.rx_rate_kbps ? in.rx_rate_kbps : in.tx_rate_kbps;

  ev.per_core_noise_valid = 1;
  ev.noise_core0 = static_cast<int8_t>(noise);
  ev.noise_core1 = static_cast<int8_t>(noise);

  ev.txrx_stats_present = 1;
  ev.txrx_stats_valid = (in.tx_frames_delta || in.rx_frames_delta || in.tx_rate_kbps || in.rx_rate_kbps) ? 1 : 0;

  if (in.channel) {
    ev.channel = in.channel;
    ev.channel_flags = in.channel_flags;
  }
}

enum sheng_wifi_lqm_reason : uint8_t {
  SHENG_LQM_SKIP = 0,
  SHENG_LQM_JOIN = 1,
  SHENG_LQM_BSSID_CHANGE = 2,
  SHENG_LQM_FOLLOWUP = 3,
  SHENG_LQM_WAKE = 4,
  SHENG_LQM_RSSI_DELTA = 5,
  SHENG_LQM_PERIODIC = 6,
};

struct sheng_wifi_lqm_tracker {
  bool     active;
  bool     followup_pending;
  uint8_t  bssid[6];
  int32_t  last_rssi;
  uint64_t last_sent_ms;
  uint64_t last_tick_ms;
  uint64_t prev_tx_pkts;
  uint64_t prev_rx_pkts;
  uint32_t sent_count;
  uint32_t suppressed_count;
};

static inline void sheng_wifi_lqm_reset(sheng_wifi_lqm_tracker &t) {
  t.active = false;
  t.followup_pending = false;
  memset(t.bssid, 0, sizeof(t.bssid));
  t.last_rssi = 0;
  t.last_sent_ms = 0;
  t.last_tick_ms = 0;
  t.prev_tx_pkts = 0;
  t.prev_rx_pkts = 0;
}

static inline bool sheng_wifi_lqm_same_bssid(const uint8_t a[6], const uint8_t b[6]) {
  return memcmp(a, b, 6) == 0;
}

static inline int32_t sheng_wifi_lqm_abs_diff(int32_t a, int32_t b) {
  const int32_t d = a - b;
  return d < 0 ? -d : d;
}

// Compute frame deltas since last LQM emission (saturating at 0 on counter reset).
static inline void sheng_wifi_lqm_take_deltas(sheng_wifi_lqm_tracker &t, uint64_t tx_total, uint64_t rx_total,
                                              uint32_t &tx_delta, uint32_t &rx_delta) {
  const uint64_t dt = tx_total >= t.prev_tx_pkts ? (tx_total - t.prev_tx_pkts) : 0ull;
  const uint64_t dr = rx_total >= t.prev_rx_pkts ? (rx_total - t.prev_rx_pkts) : 0ull;
  tx_delta = dt > 0xffffffffull ? 0xffffffffu : static_cast<uint32_t>(dt);
  rx_delta = dr > 0xffffffffull ? 0xffffffffu : static_cast<uint32_t>(dr);
  t.prev_tx_pkts = tx_total;
  t.prev_rx_pkts = rx_total;
}

// Triggered immediately on on_connect_done(NW_RES_OK): always emit initial LQM(39)
// and arm one follow-up frame after SHENG_WIFI_LQM_JOIN_FOLLOWUP_MS.
static inline sheng_wifi_lqm_reason sheng_wifi_lqm_on_join(sheng_wifi_lqm_tracker &t, uint64_t now_ms,
                                                           const uint8_t bssid[6], int32_t rssi_dbm,
                                                           uint64_t tx_total, uint64_t rx_total) {
  t.active = true;
  t.followup_pending = true;
  memcpy(t.bssid, bssid, 6);
  t.last_rssi = sheng_wifi_lqm_clamp_rssi(rssi_dbm);
  t.last_sent_ms = now_ms;
  t.last_tick_ms = now_ms;
  t.prev_tx_pkts = tx_total;
  t.prev_rx_pkts = rx_total;
  t.sent_count++;
  return SHENG_LQM_JOIN;
}

// Triggered on hardware RSSI update callback (on_link_update).
static inline sheng_wifi_lqm_reason sheng_wifi_lqm_on_signal_update(sheng_wifi_lqm_tracker &t, uint64_t now_ms,
                                                                    const uint8_t bssid[6], int32_t rssi_dbm) {
  const int32_t clamped = sheng_wifi_lqm_clamp_rssi(rssi_dbm);
  const bool bssid_changed = !t.active || !sheng_wifi_lqm_same_bssid(t.bssid, bssid);
  if (bssid_changed) {
    t.active = true;
    t.followup_pending = true;
    memcpy(t.bssid, bssid, 6);
    t.last_rssi = clamped;
    t.last_sent_ms = now_ms;
    t.last_tick_ms = now_ms;
    t.sent_count++;
    return SHENG_LQM_BSSID_CHANGE;
  }
  const uint64_t elapsed = now_ms >= t.last_sent_ms ? (now_ms - t.last_sent_ms) : SHENG_WIFI_LQM_MIN_INTERVAL_MS;
  const bool bars_changed = sheng_wifi_lqm_rssi_to_bars(clamped) != sheng_wifi_lqm_rssi_to_bars(t.last_rssi);
  const bool rssi_changed = sheng_wifi_lqm_abs_diff(clamped, t.last_rssi) >= SHENG_WIFI_LQM_RSSI_DELTA_DBM;
  if ((bars_changed || rssi_changed) && elapsed >= SHENG_WIFI_LQM_MIN_INTERVAL_MS) {
    t.last_rssi = clamped;
    t.last_sent_ms = now_ms;
    t.followup_pending = false;
    t.sent_count++;
    return SHENG_LQM_RSSI_DELTA;
  }
  t.suppressed_count++;
  return SHENG_LQM_SKIP;
}

// Triggered by 1 Hz periodic monitor loop while link is UP.
static inline sheng_wifi_lqm_reason sheng_wifi_lqm_on_tick(sheng_wifi_lqm_tracker &t, uint64_t now_ms,
                                                           const uint8_t bssid[6], int32_t rssi_dbm) {
  const int32_t clamped = sheng_wifi_lqm_clamp_rssi(rssi_dbm);
  const uint64_t tick_gap = (t.last_tick_ms && now_ms >= t.last_tick_ms) ? (now_ms - t.last_tick_ms) : 0ull;
  t.last_tick_ms = now_ms;

  if (!t.active) {
    t.active = true;
    t.followup_pending = true;
    memcpy(t.bssid, bssid, 6);
    t.last_rssi = clamped;
    t.last_sent_ms = now_ms;
    t.sent_count++;
    return SHENG_LQM_JOIN;
  }
  if (!sheng_wifi_lqm_same_bssid(t.bssid, bssid)) {
    t.followup_pending = true;
    memcpy(t.bssid, bssid, 6);
    t.last_rssi = clamped;
    t.last_sent_ms = now_ms;
    t.sent_count++;
    return SHENG_LQM_BSSID_CHANGE;
  }

  const uint64_t elapsed = now_ms >= t.last_sent_ms ? (now_ms - t.last_sent_ms) : SHENG_WIFI_LQM_PERIODIC_MS;
  if (t.followup_pending && elapsed >= SHENG_WIFI_LQM_JOIN_FOLLOWUP_MS) {
    t.followup_pending = false;
    t.last_rssi = clamped;
    t.last_sent_ms = now_ms;
    t.sent_count++;
    return SHENG_LQM_FOLLOWUP;
  }
  if (tick_gap >= SHENG_WIFI_LQM_WAKE_GAP_MS && elapsed >= SHENG_WIFI_LQM_MIN_INTERVAL_MS) {
    t.followup_pending = false;
    t.last_rssi = clamped;
    t.last_sent_ms = now_ms;
    t.sent_count++;
    return SHENG_LQM_WAKE;
  }
  const bool bars_changed = sheng_wifi_lqm_rssi_to_bars(clamped) != sheng_wifi_lqm_rssi_to_bars(t.last_rssi);
  const bool rssi_changed = sheng_wifi_lqm_abs_diff(clamped, t.last_rssi) >= SHENG_WIFI_LQM_RSSI_DELTA_DBM;
  if ((bars_changed || rssi_changed) && elapsed >= SHENG_WIFI_LQM_MIN_INTERVAL_MS) {
    t.followup_pending = false;
    t.last_rssi = clamped;
    t.last_sent_ms = now_ms;
    t.sent_count++;
    return SHENG_LQM_RSSI_DELTA;
  }
  if (elapsed >= SHENG_WIFI_LQM_PERIODIC_MS) {
    t.followup_pending = false;
    t.last_rssi = clamped;
    t.last_sent_ms = now_ms;
    t.sent_count++;
    return SHENG_LQM_PERIODIC;
  }
  return SHENG_LQM_SKIP;
}
