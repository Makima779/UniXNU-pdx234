/* SPDX-License-Identifier: BSD-2-Clause-Patent
 * Offline host unit tests for NM-R80 Wi-Fi fixes:
 *   1. ath12k dp_peer peer_id==0 lookup + lifecycle/race/cleanup invariants
 *   2. nw_mainline known_freq cache + queued_scan + passive country IE parser
 *   3. ShengWifiUserClient IO80211 selector 0/1/5/7 length/descriptor/EIO contract
 */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Part 1: ath12k dp_peer peer_id == 0 & lifecycle model (mirrors dp_peer.c/peer.c)
 * ========================================================================= */
#define ATH12K_DP_PEER_ID_INVALID 0x3FFF
#define ATH12K_PEER_ML_ID_VALID   (1u << 13)
#define ATH12K_DP_PEER_TABLE_DEVICE_ID_SHIFT 10
#define ATH12K_GROUP_MAX_RADIO    4
#define ATH12K_NUM_MAX_LINKS      15
#define ATH12K_DP_PEERS_CAP       (1u << 14)

struct test_dp_peer;

struct test_dp_link_peer {
    struct test_dp_link_peer *next;
    struct test_dp_peer *dp_peer;
    int vdev_id;
    uint8_t addr[6];
    int peer_id;
    uint16_t ast_hash;
    uint16_t hw_peer_id;
    uint8_t link_id;
    uint8_t hw_link_id;
    bool in_rhash;
};

struct test_dp_peer {
    bool is_mlo;
    uint8_t addr[6];
    int peer_id;
    uint8_t hw_links[ATH12K_GROUP_MAX_RADIO];
    struct test_dp_link_peer *link_peers[ATH12K_NUM_MAX_LINKS];
};

struct test_dp_hw {
    struct test_dp_peer *dp_peers[ATH12K_DP_PEERS_CAP];
};

struct test_dp {
    uint8_t device_id;
    struct test_dp_link_peer *peers_head;
    struct test_dp_link_peer *rhash_entry; /* single-slot simplified rhash for addr */
};

struct test_pdev_dp {
    struct test_dp *dp;
    struct test_dp_hw *dp_hw;
    uint8_t hw_link_id;
};

static uint16_t dp_peer_get_peerid_index(const struct test_dp *dp, uint16_t peer_id) {
    return (peer_id & ATH12K_PEER_ML_ID_VALID)
               ? peer_id
               : (uint16_t)(((uint16_t)dp->device_id << ATH12K_DP_PEER_TABLE_DEVICE_ID_SHIFT) | peer_id);
}

static struct test_dp_peer *dp_peer_find_by_peerid(struct test_pdev_dp *dp_pdev, uint16_t peer_id) {
    /* NM-R80 fix: peer_id == 0 is valid on WCN7850 firmware! */
    if (peer_id >= ATH12K_DP_PEER_ID_INVALID)
        return NULL;
    uint16_t index = dp_peer_get_peerid_index(dp_pdev->dp, peer_id);
    return dp_pdev->dp_hw->dp_peers[index];
}

static struct test_dp_link_peer *dp_link_peer_find_by_peerid(struct test_pdev_dp *dp_pdev, uint16_t peer_id) {
    if (dp_pdev->hw_link_id >= ATH12K_GROUP_MAX_RADIO)
        return NULL;
    struct test_dp_peer *dp_peer = dp_peer_find_by_peerid(dp_pdev, peer_id);
    if (!dp_peer)
        return NULL;
    uint8_t link_id = dp_peer->hw_links[dp_pdev->hw_link_id];
    if (link_id >= ATH12K_NUM_MAX_LINKS)
        return NULL;
    return dp_peer->link_peers[link_id];
}

static struct test_dp_link_peer *dp_rx_h_find_link_peer(struct test_pdev_dp *dp_pdev, uint16_t rxcb_peer_id, const uint8_t *addr2) {
    struct test_dp_link_peer *peer = NULL;
    if (rxcb_peer_id < ATH12K_DP_PEER_ID_INVALID)
        peer = dp_link_peer_find_by_peerid(dp_pdev, rxcb_peer_id);
    if (peer)
        return peer;
    if (addr2 && dp_pdev->dp->rhash_entry && memcmp(dp_pdev->dp->rhash_entry->addr, addr2, 6) == 0)
        return dp_pdev->dp->rhash_entry;
    return NULL;
}

static void dp_link_peer_detach_locked(struct test_dp *dp, struct test_dp_hw *dp_hw, struct test_dp_link_peer *peer) {
    if (!peer)
        return;
    struct test_dp_peer *dp_peer = peer->dp_peer;
    if (dp_peer && dp_hw) {
        if (peer->hw_link_id < ATH12K_GROUP_MAX_RADIO)
            dp_peer->hw_links[peer->hw_link_id] = 0;
        if (peer->link_id < ATH12K_NUM_MAX_LINKS && dp_peer->link_peers[peer->link_id] == peer)
            dp_peer->link_peers[peer->link_id] = NULL;
        if (peer->peer_id >= 0 && peer->peer_id < ATH12K_DP_PEER_ID_INVALID) {
            uint16_t idx = dp_peer_get_peerid_index(dp, (uint16_t)peer->peer_id);
            if (dp_hw->dp_peers[idx] == dp_peer)
                dp_hw->dp_peers[idx] = NULL;
        }
    }
    peer->dp_peer = NULL;
    if (dp->rhash_entry == peer) {
        dp->rhash_entry = NULL;
        peer->in_rhash = false;
    }
}

static int dp_link_peer_assign(struct test_dp *dp, struct test_dp_hw *dp_hw,
                               struct test_dp_peer *dp_peer, struct test_dp_link_peer *peer,
                               uint8_t link_id, uint32_t hw_link_id) {
    if (peer->peer_id < 0 || peer->peer_id >= ATH12K_DP_PEER_ID_INVALID ||
        peer->link_id >= ATH12K_NUM_MAX_LINKS || hw_link_id >= ATH12K_GROUP_MAX_RADIO)
        return -EINVAL;
    if (!dp_peer->is_mlo) {
        if (dp_peer->peer_id >= 0 && dp_peer->peer_id < ATH12K_DP_PEER_ID_INVALID &&
            dp_peer->peer_id != peer->peer_id) {
            uint16_t old_idx = dp_peer_get_peerid_index(dp, (uint16_t)dp_peer->peer_id);
            if (dp_hw->dp_peers[old_idx] == dp_peer)
                dp_hw->dp_peers[old_idx] = NULL;
        }
        dp_peer->peer_id = peer->peer_id;
    }
    peer->dp_peer = dp_peer;
    peer->hw_link_id = (uint8_t)hw_link_id;
    dp_peer->hw_links[hw_link_id] = link_id;
    uint16_t idx = dp_peer_get_peerid_index(dp, (uint16_t)peer->peer_id);
    dp_peer->link_peers[peer->link_id] = peer;
    dp_hw->dp_peers[idx] = dp_peer;
    dp->rhash_entry = peer;
    peer->in_rhash = true;
    return 0;
}

static void dp_link_peer_map_update(struct test_dp *dp, struct test_dp_hw *dp_hw,
                                    struct test_dp_link_peer *peer, uint16_t new_peer_id,
                                    uint16_t ast_hash, uint16_t hw_peer_id) {
    int old_peer_id = peer->peer_id;
    peer->peer_id = new_peer_id;
    peer->ast_hash = ast_hash;
    peer->hw_peer_id = hw_peer_id;
    if (peer->dp_peer && !peer->dp_peer->is_mlo) {
        struct test_dp_peer *dp_peer = peer->dp_peer;
        if (old_peer_id >= 0 && old_peer_id < ATH12K_DP_PEER_ID_INVALID) {
            uint16_t old_idx = dp_peer_get_peerid_index(dp, (uint16_t)old_peer_id);
            if (dp_hw->dp_peers[old_idx] == dp_peer)
                dp_hw->dp_peers[old_idx] = NULL;
        }
        if (new_peer_id < ATH12K_DP_PEER_ID_INVALID) {
            uint16_t new_idx = dp_peer_get_peerid_index(dp, new_peer_id);
            dp_peer->peer_id = new_peer_id;
            dp_hw->dp_peers[new_idx] = dp_peer;
        }
    }
}

static void test_ath12k_peer_lifecycle(void) {
    struct test_dp_hw *dp_hw = calloc(1, sizeof(*dp_hw));
    assert(dp_hw != NULL);
    struct test_dp dp = { .device_id = 0 };
    struct test_pdev_dp pdev = { .dp = &dp, .dp_hw = dp_hw, .hw_link_id = 0 };

    /* 1. Initial join assigned peer_id = 1 */
    struct test_dp_peer *dp1 = calloc(1, sizeof(*dp1));
    struct test_dp_link_peer *lp1 = calloc(1, sizeof(*lp1));
    dp1->peer_id = ATH12K_DP_PEER_ID_INVALID;
    lp1->peer_id = 1; lp1->link_id = 0; lp1->vdev_id = 0;
    memcpy(lp1->addr, "\x02\x11\x22\x33\x44\x55", 6);
    assert(dp_link_peer_assign(&dp, dp_hw, dp1, lp1, 0, 0) == 0);
    assert(dp_peer_find_by_peerid(&pdev, 1) == dp1);
    assert(dp_link_peer_find_by_peerid(&pdev, 1) == lp1);
    assert(dp_peer_find_by_peerid(&pdev, 0) == NULL);

    /* 2. Disconnect & reconnect where FW allocates peer_id == 0 (the core R80 bug!) */
    dp_link_peer_detach_locked(&dp, dp_hw, lp1);
    assert(lp1->dp_peer == NULL);
    assert(dp_peer_find_by_peerid(&pdev, 1) == NULL);
    assert(dp.rhash_entry == NULL);
    free(lp1); free(dp1);

    struct test_dp_peer *dp0 = calloc(1, sizeof(*dp0));
    struct test_dp_link_peer *lp0 = calloc(1, sizeof(*lp0));
    dp0->peer_id = ATH12K_DP_PEER_ID_INVALID;
    lp0->peer_id = 0; lp0->link_id = 0; lp0->vdev_id = 0;
    memcpy(lp0->addr, "\x02\x11\x22\x33\x44\x55", 6);
    assert(dp_link_peer_assign(&dp, dp_hw, dp0, lp0, 0, 0) == 0);
    assert(dp_peer_find_by_peerid(&pdev, 0) == dp0);
    assert(dp_link_peer_find_by_peerid(&pdev, 0) == lp0);
    assert(dp_rx_h_find_link_peer(&pdev, 0, NULL) == lp0);
    assert(dp_peer_find_by_peerid(&pdev, ATH12K_DP_PEER_ID_INVALID) == NULL);
    assert(dp_peer_find_by_peerid(&pdev, 0xFFFF) == NULL);

    /* 3. Recycled peer_id == 0 race: new peer takes slot 0 before stale old peer detaches */
    struct test_dp_peer *dp_new = calloc(1, sizeof(*dp_new));
    struct test_dp_link_peer *lp_new = calloc(1, sizeof(*lp_new));
    dp_new->peer_id = ATH12K_DP_PEER_ID_INVALID;
    lp_new->peer_id = 0; lp_new->link_id = 0; lp_new->vdev_id = 0;
    memcpy(lp_new->addr, "\x02\xaa\xbb\xcc\xdd\xee", 6);
    assert(dp_link_peer_assign(&dp, dp_hw, dp_new, lp_new, 0, 0) == 0);
    assert(dp_peer_find_by_peerid(&pdev, 0) == dp_new);
    /* Detaching stale lp0 must NOT clobber dp_hw->dp_peers[0] or dp.rhash_entry! */
    dp_link_peer_detach_locked(&dp, dp_hw, lp0);
    assert(dp_peer_find_by_peerid(&pdev, 0) == dp_new);
    assert(dp_link_peer_find_by_peerid(&pdev, 0) == lp_new);
    assert(dp.rhash_entry == lp_new);
    /* Double-detach is a safe no-op */
    dp_link_peer_detach_locked(&dp, dp_hw, lp0);
    assert(dp_peer_find_by_peerid(&pdev, 0) == dp_new);
    free(lp0); free(dp0);

    /* 4. Duplicate map_event changes peer_id 0 -> 2 cleanly */
    dp_link_peer_map_update(&dp, dp_hw, lp_new, 2, 0x123, 0x45);
    assert(dp_peer_find_by_peerid(&pdev, 0) == NULL);
    assert(dp_peer_find_by_peerid(&pdev, 2) == dp_new);
    assert(dp_link_peer_find_by_peerid(&pdev, 2) == lp_new);

    /* 5. Out-of-bounds assign rejected safely */
    struct test_dp_link_peer bad = { .peer_id = ATH12K_DP_PEER_ID_INVALID, .link_id = 0 };
    assert(dp_link_peer_assign(&dp, dp_hw, dp_new, &bad, 0, 0) == -EINVAL);
    bad.peer_id = 0; bad.link_id = ATH12K_NUM_MAX_LINKS;
    assert(dp_link_peer_assign(&dp, dp_hw, dp_new, &bad, 0, 0) == -EINVAL);
    bad.link_id = 0;
    assert(dp_link_peer_assign(&dp, dp_hw, dp_new, &bad, 0, ATH12K_GROUP_MAX_RADIO) == -EINVAL);

    /* 6. Stale cleanup detaches cleanly */
    dp_link_peer_detach_locked(&dp, dp_hw, lp_new);
    assert(dp_peer_find_by_peerid(&pdev, 2) == NULL);
    assert(dp.rhash_entry == NULL);
    free(lp_new); free(dp_new);
    free(dp_hw);
    printf("PASS: test_ath12k_peer_lifecycle\n");
}

/* =========================================================================
 * Part 2: nw_mainline known_freq cache + passive country IE + queued_scan
 * ========================================================================= */
#define KNOWN_FREQ_MAX 64
#define KNOWN_FREQ_TTL_MS 600000ULL

struct known_freq_entry {
    uint8_t bssid[6];
    uint8_t ssid[32];
    uint8_t ssid_len;
    uint32_t freq_mhz;
    int signal_dbm;
    uint64_t seen_ms;
};
static struct known_freq_entry kf_tbl[KNOWN_FREQ_MAX];
static unsigned kf_cnt;

static void kf_record(const uint8_t *bssid, const uint8_t *ssid, uint8_t ssid_len, uint32_t freq_mhz, int signal_dbm, uint64_t now_ms) {
    if (!bssid || !freq_mhz || ssid_len > 32) return;
    unsigned idx = kf_cnt;
    for (unsigned i = 0; i < kf_cnt; i++) {
        if (memcmp(kf_tbl[i].bssid, bssid, 6) == 0) { idx = i; break; }
    }
    if (idx == KNOWN_FREQ_MAX) {
        idx = 0;
        for (unsigned i = 1; i < KNOWN_FREQ_MAX; i++)
            if (kf_tbl[i].seen_ms < kf_tbl[idx].seen_ms) idx = i;
    } else if (idx == kf_cnt) {
        kf_cnt++;
    }
    memcpy(kf_tbl[idx].bssid, bssid, 6);
    if (ssid && ssid_len) {
        memcpy(kf_tbl[idx].ssid, ssid, ssid_len);
        kf_tbl[idx].ssid_len = ssid_len;
    }
    kf_tbl[idx].freq_mhz = freq_mhz;
    kf_tbl[idx].signal_dbm = signal_dbm;
    kf_tbl[idx].seen_ms = now_ms;
}

static uint32_t kf_lookup(const uint8_t *ssid, size_t length, const uint8_t *address, uint64_t now_ms) {
    int best_signal = -200;
    uint32_t best_freq = 0;
    for (unsigned i = 0; i < kf_cnt; i++) {
        const struct known_freq_entry *e = &kf_tbl[i];
        if (!e->freq_mhz) continue;
        if (now_ms > e->seen_ms && now_ms - e->seen_ms > KNOWN_FREQ_TTL_MS) continue;
        if (address) {
            if (memcmp(address, e->bssid, 6) != 0) continue;
            return e->freq_mhz;
        }
        if (e->ssid_len == length && memcmp(e->ssid, ssid, length) == 0 && e->signal_dbm > best_signal) {
            best_signal = e->signal_dbm;
            best_freq = e->freq_mhz;
        }
    }
    return best_freq;
}

static bool extract_country_ie(const uint8_t *ie, size_t ie_len, uint8_t out_cc[2]) {
    for (size_t o = 0; o + 2 <= ie_len && o + 2 + ie[o + 1] <= ie_len; o += 2 + ie[o + 1]) {
        if (ie[o] == 7 && ie[o + 1] >= 2 &&
            ie[o + 2] >= 'A' && ie[o + 2] <= 'Z' &&
            ie[o + 3] >= 'A' && ie[o + 3] <= 'Z' &&
            !(ie[o + 2] == 'X' && ie[o + 3] == 'X')) {
            out_cc[0] = ie[o + 2]; out_cc[1] = ie[o + 3];
            return true;
        }
    }
    return false;
}

static void test_known_freq_and_country(void) {
    memset(kf_tbl, 0, sizeof(kf_tbl));
    kf_cnt = 0;
    const uint8_t b5[6] = {0x02, 0, 0, 0, 0, 5};
    const uint8_t b2[6] = {0x02, 0, 0, 0, 0, 2};
    const uint8_t b5_weak[6] = {0x02, 0, 0, 0, 0, 9};

    kf_record(b5, (const uint8_t *)"TestAP-5G", 9, 5745, -22, 10000);
    kf_record(b5_weak, (const uint8_t *)"TestAP-5G", 9, 5180, -78, 10000);
    kf_record(b2, (const uint8_t *)"TestAP-24G", 10, 2462, -16, 12000);

    /* Even if bsses[] only has 2.4G, known_freq returns 5745 MHz (strongest signal) */
    assert(kf_lookup((const uint8_t *)"TestAP-5G", 9, NULL, 60000) == 5745);
    /* Exact BSSID overrides signal sorting */
    assert(kf_lookup((const uint8_t *)"TestAP-5G", 9, b5_weak, 60000) == 5180);
    /* TTL expiry (> 600s) drops stale entry */
    assert(kf_lookup((const uint8_t *)"TestAP-5G", 9, NULL, 620000) == 0);

    /* LRU eviction > 64 entries: oldest evicted, newest retained */
    memset(kf_tbl, 0, sizeof(kf_tbl));
    kf_cnt = 0;
    for (unsigned i = 0; i < 80; i++) {
        uint8_t mac[6] = {0x02, 0x10, 0, 0, (uint8_t)(i >> 8), (uint8_t)i};
        char name[16];
        int n = snprintf(name, sizeof(name), "AP-%u", i);
        kf_record(mac, (const uint8_t *)name, (uint8_t)n, 5180 + (i % 4) * 20, -40, 1000 + i * 10);
    }
    assert(kf_cnt == KNOWN_FREQ_MAX);
    assert(kf_lookup((const uint8_t *)"AP-0", 4, NULL, 2000) == 0);
    assert(kf_lookup((const uint8_t *)"AP-79", 5, NULL, 2000) == 5180 + (79 % 4) * 20);

    /* Passive country IE: skips XX, malformed, picks CN */
    uint8_t cc[2] = {0, 0};
    const uint8_t bad_xx[] = {7, 3, 'X', 'X', 0x20};
    assert(!extract_country_ie(bad_xx, sizeof(bad_xx), cc));
    const uint8_t trunc_ie[] = {7, 10, 'C', 'N'};
    assert(!extract_country_ie(trunc_ie, sizeof(trunc_ie), cc));
    const uint8_t good_cn[] = {0, 2, 'H', 'i', 7, 6, 'C', 'N', 0x20, 1, 13, 20};
    assert(extract_country_ie(good_cn, sizeof(good_cn), cc));
    assert(cc[0] == 'C' && cc[1] == 'N');
    printf("PASS: test_known_freq_and_country\n");
}

/* =========================================================================
 * Part 3: ShengWifiUserClient IO80211 selector 0/1/5/7 contract model
 * ========================================================================= */
#define SIOCSA80211 0x802869c8u
#define SIOCGA80211 0xc02869c9u
#define UC_INPUT_SIZE 0x3c30u
#define UC_REQ_AT     0x3c08u
#define UC_DATA_AT    8u
#define UC_DATA_MAX   0x3c00u

struct mock_req {
    char req_if_name[16];
    int32_t req_type;
    int32_t req_val;
    uint32_t req_len;
    uint32_t req_kernel;
    uintptr_t req_data;
};
_Static_assert(sizeof(struct mock_req) == 40, "apple80211req must be 40 bytes");

struct mock_uc_args {
    const void *in_buf;
    uint32_t in_size;
    void *out_buf;
    uint32_t out_size;
    bool use_ool_out;
    uint32_t ool_desc_len;
};

static int g_scan_cursor = 0;

static int mock_apple80211_ioctl(uint32_t cmd, struct mock_req *rq) {
    bool set = (cmd == SIOCSA80211);
    if (!set && cmd != SIOCGA80211) return EOPNOTSUPP;
    if (set) {
        if (rq->req_type == 10) { g_scan_cursor = 0; return 0; }
        return 0;
    }
    switch (rq->req_type) {
    case 16: /* kState (value-only get) */
        assert(rq->req_len == 0 && rq->req_data == 0);
        rq->req_val = 4;
        return 0;
    case 51: /* kCountryCode (3-byte buffer get!) */
        assert(rq->req_len == 3 && rq->req_data != 0);
        memcpy((void *)rq->req_data, "CN", 3);
        rq->req_len = 3;
        return 0;
    case 43: /* kDriverVersion (BindToInterfaceWithService: sent=0, room=384) */
        assert(rq->req_len == 384 && rq->req_data != 0);
        memcpy((void *)rq->req_data, "nativewifi 1", 13);
        return 0;
    case 11: /* kScanResult (2280-byte buffer get, EIO at end!) */
        assert(rq->req_len == 0x8e8 && rq->req_data != 0);
        if (g_scan_cursor >= 2) { g_scan_cursor = 0; return EIO; }
        memset((void *)rq->req_data, 0x41 + g_scan_cursor, 0x8e8);
        g_scan_cursor++;
        return 0;
    case 27: /* kSupportedChannels (OOL > 4096 bytes) */
        assert(rq->req_len == 4824 && rq->req_data != 0);
        memset((void *)rq->req_data, 0x55, 4824);
        return 0;
    default:
        return EOPNOTSUPP;
    }
}

static int mock_uc_external_method(uint32_t selector, struct mock_uc_args *args) {
    if (!args) return -1;
    if (selector == 1 || selector == 5 || selector == 7) {
        if (!args->out_buf || args->out_size < 1) return -1;
        *(uint8_t *)args->out_buf = (selector == 1) ? 1 : 0;
        args->out_size = 1;
        return 0;
    }
    if (selector != 0) return -2; /* kIOReturnUnsupported */
    if (!args->in_buf || args->in_size != UC_INPUT_SIZE) return -1;

    uint8_t *input = malloc(UC_INPUT_SIZE);
    assert(input != NULL);
    memcpy(input, args->in_buf, UC_INPUT_SIZE);
    int result = -1;

    uint32_t code = 0, sent = 0, length = 0;
    memcpy(&code, input, 4);
    memcpy(&sent, input + 4, 4);
    memcpy(&length, input + UC_REQ_AT + 24, 4);
    bool set = (code == SIOCSA80211);
    bool get = (code == SIOCGA80211);
    uint32_t room = args->out_size;
    if (!length) {
        if (set) length = sent;
        else if (sent > 0) length = sent < room ? sent : room;
        else if (room != 4) length = room;
        if (length > UC_DATA_MAX) length = UC_DATA_MAX;
        memcpy(input + UC_REQ_AT + 24, &length, 4);
    }
    if ((set || get) && length <= UC_DATA_MAX && sent <= UC_DATA_MAX) {
        if (sent < length) memset(input + UC_DATA_AT + sent, 0, length - sent);
        struct mock_req rq;
        memcpy(&rq, input + UC_REQ_AT, sizeof(rq));
        rq.req_kernel = 1;
        rq.req_len = length;
        rq.req_data = length ? (uintptr_t)(input + UC_DATA_AT) : 0;
        result = mock_apple80211_ioctl(code, &rq);
        if (!result && get) {
            uint32_t out_len = rq.req_len <= UC_DATA_MAX ? rq.req_len : UC_DATA_MAX;
            uint32_t val_u32 = (uint32_t)rq.req_val;
            const void *from = out_len ? (const void *)(input + UC_DATA_AT) : (const void *)&val_u32;
            uint32_t bytes = out_len ? out_len : 4;
            if (args->out_buf) {
                uint32_t cap = args->out_size;
                if (args->use_ool_out && args->ool_desc_len < cap) cap = args->ool_desc_len;
                uint32_t n = bytes < cap ? bytes : cap;
                memcpy(args->out_buf, from, n);
                args->out_size = n;
            }
        }
    }
    free(input);
    return result;
}

static void test_userclient_contract(void) {
    uint8_t b = 0xff;
    struct mock_uc_args a = { .out_buf = &b, .out_size = 1 };
    assert(mock_uc_external_method(1, &a) == 0 && b == 1 && a.out_size == 1);
    assert(mock_uc_external_method(5, &a) == 0 && b == 0 && a.out_size == 1);
    assert(mock_uc_external_method(7, &a) == 0 && b == 0 && a.out_size == 1);
    assert(mock_uc_external_method(99, &a) == -2);

    uint8_t *in = calloc(1, UC_INPUT_SIZE);
    assert(in != NULL);

    /* 1. Value-only Get (kState = 16): sent=0, room=4 */
    uint32_t code = SIOCGA80211, sent = 0, val_out = 0;
    int32_t req_type = 16;
    memcpy(in, &code, 4); memcpy(in + 4, &sent, 4);
    memcpy(in + UC_REQ_AT + 16, &req_type, 4);
    struct mock_uc_args g1 = { .in_buf = in, .in_size = UC_INPUT_SIZE, .out_buf = &val_out, .out_size = 4 };
    assert(mock_uc_external_method(0, &g1) == 0 && val_out == 4 && g1.out_size == 4);

    /* 2. 3-byte buffer Get (kCountryCode = 51): sent=3, room=3 (must NOT treat as value-only!) */
    memset(in, 0, UC_INPUT_SIZE);
    sent = 3; req_type = 51;
    char cc_out[4] = {0};
    memcpy(in, &code, 4); memcpy(in + 4, &sent, 4);
    memcpy(in + UC_REQ_AT + 16, &req_type, 4);
    struct mock_uc_args g2 = { .in_buf = in, .in_size = UC_INPUT_SIZE, .out_buf = cc_out, .out_size = 3 };
    assert(mock_uc_external_method(0, &g2) == 0 && g2.out_size == 3 && strcmp(cc_out, "CN") == 0);

    /* 3. BindToInterfaceWithService probe (kDriverVersion = 43): sent=0, room=384 */
    memset(in, 0, UC_INPUT_SIZE);
    sent = 0; req_type = 43;
    char drv_out[384] = {0};
    memcpy(in, &code, 4); memcpy(in + 4, &sent, 4);
    memcpy(in + UC_REQ_AT + 16, &req_type, 4);
    struct mock_uc_args g3 = { .in_buf = in, .in_size = UC_INPUT_SIZE, .out_buf = drv_out, .out_size = 384 };
    assert(mock_uc_external_method(0, &g3) == 0 && g3.out_size == 384 && strcmp(drv_out, "nativewifi 1") == 0);

    /* 4. kScanResult loop ending in exact EIO (5) — zero errno=3 pollution! */
    g_scan_cursor = 0;
    uint8_t *scan_out = calloc(1, 0x8e8);
    memset(in, 0, UC_INPUT_SIZE);
    sent = 0x8e8; req_type = 11;
    memcpy(in, &code, 4); memcpy(in + 4, &sent, 4);
    memcpy(in + UC_REQ_AT + 16, &req_type, 4);
    struct mock_uc_args g4 = { .in_buf = in, .in_size = UC_INPUT_SIZE, .out_buf = scan_out, .out_size = 0x8e8 };
    assert(mock_uc_external_method(0, &g4) == 0 && scan_out[0] == 0x41);
    g4.out_size = 0x8e8;
    assert(mock_uc_external_method(0, &g4) == 0 && scan_out[0] == 0x42);
    g4.out_size = 0x8e8;
    assert(mock_uc_external_method(0, &g4) == EIO); /* Exact 5, NOT -1! */
    free(scan_out);

    /* 5. OOL large output > 4096 bytes (kSupportedChannels = 27) */
    uint8_t *ool_out = calloc(1, 4824);
    memset(in, 0, UC_INPUT_SIZE);
    sent = 4824; req_type = 27;
    memcpy(in, &code, 4); memcpy(in + 4, &sent, 4);
    memcpy(in + UC_REQ_AT + 16, &req_type, 4);
    struct mock_uc_args g5 = { .in_buf = in, .in_size = UC_INPUT_SIZE, .out_buf = ool_out, .out_size = 4824, .use_ool_out = true, .ool_desc_len = 4824 };
    assert(mock_uc_external_method(0, &g5) == 0 && g5.out_size == 4824 && ool_out[4823] == 0x55);
    free(ool_out);

    /* 6. Boundary rejections */
    memset(in, 0, UC_INPUT_SIZE);
    sent = UC_DATA_MAX + 1; memcpy(in, &code, 4); memcpy(in + 4, &sent, 4);
    struct mock_uc_args bad1 = { .in_buf = in, .in_size = UC_INPUT_SIZE, .out_buf = &val_out, .out_size = 4 };
    assert(mock_uc_external_method(0, &bad1) == -1);
    struct mock_uc_args bad2 = { .in_buf = in, .in_size = 16, .out_buf = &val_out, .out_size = 4 };
    assert(mock_uc_external_method(0, &bad2) == -1);

    free(in);
    printf("PASS: test_userclient_contract\n");
}

int main(void) {
    test_ath12k_peer_lifecycle();
    test_known_freq_and_country();
    test_userclient_contract();
    printf("ALL NM-R80 OFFLINE UNIT TESTS PASSED\n");
    return 0;
}
