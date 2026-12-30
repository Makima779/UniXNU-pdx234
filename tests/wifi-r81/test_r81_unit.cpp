// NM-R81 Host Unit Tests: 24A446 LQM(39)/RSSI ABI layout + dBm->bars exact parity + state machine.
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "WifiLqm.h"

static uint32_t g_checks = 0;
#define CHECK(cond, msg) do { \
  if (!(cond)) { \
    fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
    return 1; \
  } \
  g_checks++; \
} while (0)

// Exact 24A446 wifid (@0x100024ab8) + SpringBoard (@0x224b78178) float calculation.
static float apple24a446_scaled_rssi(int32_t rssi_dbm) {
  const float x = static_cast<float>(rssi_dbm) + 77.5f;
  const float denom = 2.0f * fabsf(sqrtf(x * x + 450.0f));
  return (x / denom) + 0.5f;
}

static uint32_t apple24a446_sb_bars(int32_t rssi_dbm, bool associated) {
  if (!associated) return 0u;
  const float scaled = apple24a446_scaled_rssi(rssi_dbm);
  float v = ceilf(scaled * 3.0f);
  if (v < 1.0f) v = 1.0f;
  if (v > 3.0f) v = 3.0f;
  return static_cast<uint32_t>(v);
}

// Mirror of WifiNet.cpp link_event (32 bytes) to lock all event structs together.
struct link_event_mirror {
  uint8_t down, unused0[3];
  int32_t rssi;
  uint16_t snr, noise;
  uint8_t unused1[4];
  uint8_t involuntary, unused2[3];
  uint32_t reason, subreason;
  uint8_t unused3[4];
};
static_assert(sizeof(link_event_mirror) == SHENG_WIFI_LINK_EVENT_BYTES, "link_event size");
static_assert(__builtin_offsetof(link_event_mirror, rssi) == 4, "link_event rssi offset");
static_assert(__builtin_offsetof(link_event_mirror, snr) == 8, "link_event snr offset");
static_assert(__builtin_offsetof(link_event_mirror, noise) == 10, "link_event noise offset");
static_assert(__builtin_offsetof(link_event_mirror, involuntary) == 16, "link_event invol offset");
static_assert(__builtin_offsetof(link_event_mirror, reason) == 20, "link_event reason offset");
static_assert(__builtin_offsetof(link_event_mirror, subreason) == 24, "link_event subreason offset");

static int test_layout_and_wire_encoding() {
  sheng_wifi_lqm_event27 ev;
  memset(&ev, 0xaa, sizeof(ev));

  sheng_wifi_lqm_sample s{};
  s.rssi_dbm = -26;
  s.noise_dbm = -95;
  s.channel = 149;
  s.channel_flags = 0x10u | 0x400u; // 5 GHz + 80 MHz
  s.tx_frames_delta = 120;
  s.rx_frames_delta = 340;
  s.tx_rate_kbps = 1441000;
  s.rx_rate_kbps = 1201000;
  s.cca_pct = 12;

  sheng_wifi_lqm_fill(ev, s);

  const uint8_t *raw = reinterpret_cast<const uint8_t *>(&ev);
  CHECK(raw[0x000] == 1, "rssi_valid byte");
  int32_t wire_rssi = 0; memcpy(&wire_rssi, raw + 0x004, 4);
  CHECK(wire_rssi == -26, "wire rssi at +0x004");
  CHECK(raw[0x008] == 1, "per_core_rssi_valid byte");
  CHECK(static_cast<int8_t>(raw[0x009]) == -26, "core0 rssi at +0x009");
  CHECK(static_cast<int8_t>(raw[0x00a]) == -26, "core1 rssi at +0x00a");
  CHECK(raw[0x009] != 0x80 && raw[0x00a] != 0x80, "core rssi must not be 0x80");
  CHECK(raw[0x00b] == 1, "snr_valid byte");
  int16_t wire_snr = 0; memcpy(&wire_snr, raw + 0x00c, 2);
  CHECK(wire_snr == 69, "wire snr at +0x00c (-26 - -95 = 69)");
  CHECK(raw[0x00e] == 1, "noise_valid byte");
  int16_t wire_noise = 0; memcpy(&wire_noise, raw + 0x010, 2);
  CHECK(wire_noise == -95, "wire noise at +0x010");
  CHECK(raw[0x012] == 1 && static_cast<int8_t>(raw[0x013]) == 12, "cca at +0x012/+0x013");

  uint32_t u = 0;
  memcpy(&u, raw + 0x06c, 4); CHECK(u == 120, "tx_frames at +0x06c");
  memcpy(&u, raw + 0x074, 4); CHECK(u == 340, "rx_frames at +0x074");
  memcpy(&u, raw + 0x090, 4); CHECK(u == 1441000, "tx_rate at +0x090");
  memcpy(&u, raw + 0x094, 4); CHECK(u == 1441000, "tx_fb_rate at +0x094");
  memcpy(&u, raw + 0x098, 4); CHECK(u == 1201000, "rx_rate at +0x098");

  CHECK(raw[0x1a0] == 1, "per_core_noise_valid at +0x1a0");
  CHECK(static_cast<int8_t>(raw[0x1a2]) == -95, "noise_core0 at +0x1a2");
  CHECK(static_cast<int8_t>(raw[0x1a3]) == -95, "noise_core1 at +0x1a3");
  CHECK(raw[0x22c] == 1 && raw[0x22d] == 1, "txrx_stats_valid true at +0x22c/+0x22d");

  memcpy(&u, raw + 0x244, 4); CHECK(u == 149, "channel at +0x244");
  memcpy(&u, raw + 0x248, 4); CHECK(u == (0x10u | 0x400u), "channel_flags at +0x248");

  // Clamping edge cases: -200 -> -127 (never -128 / 0x80), 0 -> -1, cca > 100 -> 100
  sheng_wifi_lqm_sample edge{};
  edge.rssi_dbm = -200;
  edge.noise_dbm = 5; // invalid -> defaults to -95
  edge.cca_pct = 250;
  sheng_wifi_lqm_fill(ev, edge);
  CHECK(ev.rssi == -127 && ev.rssi_core0 == -127 && ev.rssi_core1 == -127, "clamp floor -127 avoids 0x80");
  CHECK(ev.noise == -95 && ev.snr == 0, "snr floors at 0 when rssi < noise");
  CHECK(ev.cca == 100, "cca clamped at 100");
  CHECK(ev.txrx_stats_present == 1 && ev.txrx_stats_valid == 0, "txrx_stats_valid false when all zero");
  CHECK(ev.channel == 0 && ev.channel_flags == 0, "channel 0 omitted cleanly");

  edge.rssi_dbm = 10;
  sheng_wifi_lqm_fill(ev, edge);
  CHECK(ev.rssi == -1 && ev.rssi_core0 == -1 && ev.snr == 94, "clamp ceiling -1");
  return 0;
}

static int test_rssi_to_bars_parity() {
  // Invalid/disconnected values map to 0 bars
  CHECK(sheng_wifi_lqm_rssi_to_bars(0) == 0, "0 dBm -> 0 bars");
  CHECK(sheng_wifi_lqm_rssi_to_bars(15) == 0, "+15 dBm -> 0 bars");
  CHECK(sheng_wifi_lqm_rssi_to_bars(-128) == 0, "-128 dBm -> 0 bars");
  CHECK(sheng_wifi_lqm_rssi_to_bars(-200) == 0, "-200 dBm -> 0 bars");

  // Exhaustive parity check against 24A446 wifid + SpringBoard float math across [-127..-1]
  for (int32_t dbm = -127; dbm <= -1; dbm++) {
    const uint32_t expected = apple24a446_sb_bars(dbm, true);
    const uint32_t got = sheng_wifi_lqm_rssi_to_bars(dbm);
    if (got != expected) {
      fprintf(stderr, "MISMATCH at %d dBm: got=%u expected=%u (scaled=%.9f, scaled*3=%.9f)\n",
              dbm, got, expected, apple24a446_scaled_rssi(dbm), apple24a446_scaled_rssi(dbm) * 3.0f);
      return 1;
    }
    g_checks++;
  }
  CHECK(sheng_wifi_lqm_rssi_to_bars(-25) == 3, "-25 dBm -> 3 bars");
  CHECK(sheng_wifi_lqm_rssi_to_bars(-69) == 3, "-69 dBm -> 3 bars");
  CHECK(sheng_wifi_lqm_rssi_to_bars(-75) == 2, "-75 dBm -> 2 bars");
  CHECK(sheng_wifi_lqm_rssi_to_bars(-84) == 2, "-84 dBm -> 2 bars");
  CHECK(sheng_wifi_lqm_rssi_to_bars(-85) == 1, "-85 dBm -> 1 bar");
  CHECK(sheng_wifi_lqm_rssi_to_bars(-95) == 1, "-95 dBm -> 1 bar");
  return 0;
}

static int test_resolve_rssi_fallback() {
  CHECK(sheng_wifi_lqm_resolve_rssi(-32, -50, true, -40) == -32, "prefer status signal_dbm");
  CHECK(sheng_wifi_lqm_resolve_rssi(0, -45, true, -40) == -45, "fallback to BSS scan cache");
  CHECK(sheng_wifi_lqm_resolve_rssi(0, 0, true, -52) == -52, "fallback to same-BSSID cache");
  CHECK(sheng_wifi_lqm_resolve_rssi(0, 0, false, -52) == -60, "do not reuse stale other-BSSID RSSI");
  CHECK(sheng_wifi_lqm_resolve_rssi(0, 0, true, 0) == -60, "fallback -60 when all missing");
  CHECK(sheng_wifi_lqm_resolve_rssi(-128, -200, false, 10) == -60, "reject out-of-range values");
  return 0;
}

static int test_state_machine_flows() {
  sheng_wifi_lqm_tracker tr{};
  const uint8_t ap5[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x05};
  const uint8_t ap24[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x24};

  // 1. Cold join -> immediate JOIN emit + followup armed
  CHECK(sheng_wifi_lqm_on_join(tr, 10000, ap5, -26, 10, 20) == SHENG_LQM_JOIN, "cold join emits immediately");
  CHECK(tr.active && tr.followup_pending && tr.sent_count == 1, "post-join state");

  // 2. Rapid signal update within 1500 ms -> throttled (no storm, no wifid Too-frequent)
  CHECK(sheng_wifi_lqm_on_signal_update(tr, 10500, ap5, -35) == SHENG_LQM_SKIP, "throttle within 1500 ms");
  CHECK(sheng_wifi_lqm_on_tick(tr, 11000, ap5, -26) == SHENG_LQM_SKIP, "1000 ms tick waits for 1600 ms followup");
  CHECK(tr.suppressed_count == 1, "suppressed counter incremented");

  // 3. Follow-up at +1600..2000 ms -> emits FOLLOWUP once and clears flag
  CHECK(sheng_wifi_lqm_on_tick(tr, 12000, ap5, -26) == SHENG_LQM_FOLLOWUP, "followup emits after 1600 ms");
  CHECK(!tr.followup_pending && tr.sent_count == 2, "followup cleared");

  // 4. Steady state: minor 1..2 dBm jitter does not spam; 5 s periodic emits cleanly
  CHECK(sheng_wifi_lqm_on_tick(tr, 13000, ap5, -27) == SHENG_LQM_SKIP, "minor delta within 5 s skipped");
  CHECK(sheng_wifi_lqm_on_tick(tr, 14000, ap5, -28) == SHENG_LQM_SKIP, "2 dBm delta skipped");
  CHECK(sheng_wifi_lqm_on_tick(tr, 15000, ap5, -28) == SHENG_LQM_SKIP, "3 s still skipped");
  CHECK(sheng_wifi_lqm_on_tick(tr, 16000, ap5, -28) == SHENG_LQM_SKIP, "4 s still skipped");
  CHECK(sheng_wifi_lqm_on_tick(tr, 17000, ap5, -28) == SHENG_LQM_PERIODIC, "5 s periodic emits");
  CHECK(tr.sent_count == 3, "periodic count");

  // 5. Significant RSSI drop (>= 3 dBm) after 1500 ms -> emits immediately
  CHECK(sheng_wifi_lqm_on_signal_update(tr, 18500, ap5, -75) == SHENG_LQM_RSSI_DELTA, "3+ dBm drop after 1.5 s emits");
  CHECK(tr.last_rssi == -75 && tr.sent_count == 4, "rssi updated to -75");

  // 6. Bar boundary cross (-69 -> -70 and -84 -> -85 even though delta is only 1 dBm) after 1.5 s -> emits!
  CHECK(sheng_wifi_lqm_on_signal_update(tr, 20000, ap5, -69) == SHENG_LQM_RSSI_DELTA, "move to -69 (3 bars)");
  CHECK(sheng_wifi_lqm_on_signal_update(tr, 21600, ap5, -70) == SHENG_LQM_RSSI_DELTA, "1 dBm bar-boundary cross -69->-70 emits");
  CHECK(sheng_wifi_lqm_on_signal_update(tr, 23200, ap5, -84) == SHENG_LQM_RSSI_DELTA, "move to -84 (2 bars)");
  CHECK(sheng_wifi_lqm_on_signal_update(tr, 24800, ap5, -85) == SHENG_LQM_RSSI_DELTA, "1 dBm bar-boundary cross -84->-85 emits");

  // 7. Sleep/wake gap (>= 2500 ms tick jump) -> immediate WAKE emit
  tr.last_tick_ms = 25000;
  tr.last_sent_ms = 24800;
  CHECK(sheng_wifi_lqm_on_tick(tr, 30200, ap5, -85) == SHENG_LQM_WAKE, "5.2 s sleep/wake triggers immediate WAKE emit");
  CHECK(tr.sent_count == 9, "wake emit counted");

  // 8. Band switch TestAP-5G -> TestAP-24G (disconnect -> reset -> join -> followup)
  sheng_wifi_lqm_reset(tr);
  CHECK(!tr.active && !tr.followup_pending && tr.last_rssi == 0, "disconnect resets tracker cleanly");
  CHECK(sheng_wifi_lqm_on_join(tr, 28000, ap24, -19, 100, 200) == SHENG_LQM_JOIN, "new AP join emits immediately");
  CHECK(sheng_wifi_lqm_on_tick(tr, 29700, ap24, -19) == SHENG_LQM_FOLLOWUP, "new AP followup emits");

  // 9. Roam / BSSID change without explicit disconnect -> immediate BSSID_CHANGE emit
  CHECK(sheng_wifi_lqm_on_signal_update(tr, 30000, ap5, -24) == SHENG_LQM_BSSID_CHANGE, "roam BSSID change emits even within 1.5 s");
  CHECK(tr.followup_pending && memcmp(tr.bssid, ap5, 6) == 0, "roam arms followup for new BSSID");

  // 10. Frame delta accounting & counter-wrap saturation
  uint32_t dtx = 0, drx = 0;
  tr.prev_tx_pkts = 100; tr.prev_rx_pkts = 250;
  sheng_wifi_lqm_take_deltas(tr, 140, 310, dtx, drx);
  CHECK(dtx == 40 && drx == 60, "normal frame deltas");
  sheng_wifi_lqm_take_deltas(tr, 5, 10, dtx, drx); // counter reset
  CHECK(dtx == 0 && drx == 0 && tr.prev_tx_pkts == 5 && tr.prev_rx_pkts == 10, "counter reset saturates at 0");

  // 11. Event storm stress: 1000 rapid signal updates over 10 s -> bounded to <= 7 emissions
  sheng_wifi_lqm_reset(tr);
  CHECK(sheng_wifi_lqm_on_join(tr, 50000, ap5, -30, 0, 0) == SHENG_LQM_JOIN, "storm start join");
  const uint32_t base_sent = tr.sent_count;
  for (uint64_t ms = 50010; ms <= 60000; ms += 10) {
    int32_t rssi = (ms % 20 == 0) ? -30 : -65;
    sheng_wifi_lqm_on_signal_update(tr, ms, ap5, rssi);
  }
  const uint32_t storm_sent = tr.sent_count - base_sent;
  CHECK(storm_sent >= 5 && storm_sent <= 7, "storm bounded strictly by >= 1500 ms throttle");
  return 0;
}

int main() {
  if (test_layout_and_wire_encoding()) return 1;
  if (test_rssi_to_bars_parity()) return 1;
  if (test_resolve_rssi_fallback()) return 1;
  if (test_state_machine_flows()) return 1;
  printf("ALL_PASS checks=%u\n", g_checks);
  return 0;
}
