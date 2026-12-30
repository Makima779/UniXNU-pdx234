#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

#define UNIXNU_BB_HOST_TEST 1
#define _Thread_local thread_local
#include "bb_dylib/unixnu_bb.c"

static bool mock_orig_ap(bool wifi, bool ap_only, bool is_cs) {
    return is_cs ? false : (wifi || ap_only);
}

static int g_rel_calls = 0;
static void *g_rel_ptr = nullptr;
static void mock_release(void *p) {
    auto *c = static_cast<ub_shared_cntrl_t *>(p);
    ++g_rel_calls;
    g_rel_ptr = p;
    __atomic_fetch_sub(&c->shared_owners, 1, __ATOMIC_ACQ_REL);
}

int main() {
    /* 1. Basic helpers: Skywalk FF, shouldUseAPMediaStack, verify scope, log milestones */
    assert(unixnu_bb_is_skywalk_ff("ipTelephony", "PSVoiceOnApUseSkywalk"));
    assert(!unixnu_bb_is_skywalk_ff("ipTelephony", "OtherFeature"));
    assert(!unixnu_bb_is_skywalk_ff("other", "PSVoiceOnApUseSkywalk"));
    assert(!unixnu_bb_is_skywalk_ff(nullptr, "PSVoiceOnApUseSkywalk"));
    assert(!unixnu_bb_is_skywalk_ff("ipTelephony", nullptr));

    assert(unixnu_bb_decide_ap_media(true, false, false, false, mock_orig_ap) == true);
    assert(unixnu_bb_decide_ap_media(true, true, true, true, mock_orig_ap) == false);
    assert(unixnu_bb_decide_ap_media(false, false, false, false, mock_orig_ap) == false);
    assert(unixnu_bb_decide_ap_media(false, true, false, false, mock_orig_ap) == true);

    assert(!unixnu_bb_in_verify());
    unixnu_bb_verify_leave(); /* underflow guard */
    assert(!unixnu_bb_in_verify());
    for (int d = 1; d <= 16; ++d) { unixnu_bb_verify_enter(); assert(unixnu_bb_in_verify()); }
    for (int d = 1; d < 16; ++d) { unixnu_bb_verify_leave(); assert(unixnu_bb_in_verify()); }
    unixnu_bb_verify_leave();
    assert(!unixnu_bb_in_verify());

    assert(unixnu_bb_is_log_milestone(1) && unixnu_bb_is_log_milestone(8) && unixnu_bb_is_log_milestone(16));
    assert(!unixnu_bb_is_log_milestone(9) && !unixnu_bb_is_log_milestone(15));

    /* 2. Exact 24A446 libIPTelephony.dylib Belt #2 ARM64 prologue decoders */
    const uint32_t callq_24a446[UB_IPT_CALL_QUEUE_INSNS] = {
        0xd503237fu, 0xd100c3ffu, 0xa9014ff4u, 0xa9027bfdu,
        0x910083fdu, 0xaa0003f4u, 0x910023e8u, 0x94000013u
    };
    const uint32_t getq_24a446[UB_IPT_GET_QUEUE_INSNS] = {
        0xd503237fu, 0xa9bd57f6u, 0xa9014ff4u, 0xa9027bfdu,
        0x910083fdu, 0xaa0803f3u, 0xb030db95u, 0xf94216b4u,
        0xb4000074u, 0xf9000274u
    };
    const uint32_t sendst_24a446[UB_IPT_SEND_STATUS_INSNS] = {
        0xd503237fu, 0xd10243ffu, 0xa9055ff8u, 0xa90657f6u,
        0xa9074ff4u, 0xa9087bfdu, 0x910203fdu, 0xaa0403f5u,
        0xaa0303f7u, 0xaa0203f3u, 0xaa0103f4u, 0xaa0003f6u,
        0x910083e8u, 0x97fd295au, 0xf94013e0u
    };
    const uint32_t inst_24a446[UB_IPT_INSTANCE_INSNS] = {
        0xd503237fu, 0xd10183ffu, 0xa90357f6u, 0xa9044ff4u,
        0xa9057bfdu, 0x910143fdu, 0xaa0803f3u, 0xb030db95u,
        0xf941faa8u, 0xb50002c8u
    };

    const uint64_t slide = 0x12340000ULL;
    uint64_t getq_pc = 0, q_slot = 0, inst_pc = 0, mgr_slot = 0;
    assert(ub_decode_call_on_queue_bl(0x20eea9af8ULL + slide, callq_24a446, &getq_pc));
    assert(getq_pc == 0x20eea9b60ULL + slide);
    assert(ub_decode_get_queue_slot(getq_pc, getq_24a446, &q_slot));
    assert(q_slot == 0x270a1a428ULL + slide);

    assert(ub_decode_send_status_bl(0x20ef5f844ULL + slide, sendst_24a446, &inst_pc));
    assert(inst_pc == 0x20eea9de0ULL + slide);
    assert(ub_decode_instance_slot(inst_pc, inst_24a446, &mgr_slot));
    assert(mgr_slot == 0x270a1a3f0ULL + slide);

    assert(ub_validate_slot_pair(mgr_slot, q_slot));
    assert((q_slot - mgr_slot) == 0x38ULL);
    assert(!ub_validate_slot_pair(q_slot, mgr_slot));
    assert(!ub_validate_slot_pair(mgr_slot, mgr_slot + 512));

    /* Fail-closed mutation check across all 4 decoders */
    for (unsigned i = 0; i < UB_IPT_CALL_QUEUE_INSNS - 1; ++i) {
        uint32_t m[UB_IPT_CALL_QUEUE_INSNS]; memcpy(m, callq_24a446, sizeof m); m[i] ^= 1u;
        assert(!ub_decode_call_on_queue_bl(0x20eea9af8ULL, m, &getq_pc));
    }
    for (unsigned i = 0; i < UB_IPT_GET_QUEUE_INSNS; ++i) {
        if (i == 6 || i == 7 || i == 8) continue;
        uint32_t m[UB_IPT_GET_QUEUE_INSNS]; memcpy(m, getq_24a446, sizeof m); m[i] ^= 1u;
        assert(!ub_decode_get_queue_slot(0x20eea9b60ULL, m, &q_slot));
    }
    for (unsigned i = 0; i < UB_IPT_SEND_STATUS_INSNS; ++i) {
        if (i == 13) continue;
        uint32_t m[UB_IPT_SEND_STATUS_INSNS]; memcpy(m, sendst_24a446, sizeof m); m[i] ^= 1u;
        assert(!ub_decode_send_status_bl(0x20ef5f844ULL, m, &inst_pc));
    }
    for (unsigned i = 0; i < UB_IPT_INSTANCE_INSNS; ++i) {
        if (i == 7 || i == 8 || i == 9) continue;
        uint32_t m[UB_IPT_INSTANCE_INSNS]; memcpy(m, inst_24a446, sizeof m); m[i] ^= 1u;
        assert(!ub_decode_instance_slot(0x20eea9de0ULL, m, &mgr_slot));
    }

    /* 3. RB-tree RTPManager::m_controllers[2] -> AVCRTPStackController(1) aliaser */
    alignas(8) uint8_t ap_obj[0x60] = {}, bb_obj[0x60] = {}, bad_obj[0x60] = {};
    *(uint32_t *)(ap_obj + UB_CTRL_TYPE_OFF) = UB_RTP_TYPE_AP;
    *(uint32_t *)(bb_obj + UB_CTRL_TYPE_OFF) = UB_RTP_TYPE_BASEBAND;
    *(uint32_t *)(bad_obj + UB_CTRL_TYPE_OFF) = 99u;

    ub_shared_cntrl_t ap_c = { nullptr, 0, 0 };
    ub_shared_cntrl_t bb_c = { nullptr, 0, 0 };
    ub_ctrl_node_t nodes[2] = {};
    nodes[0].key = UB_RTP_TYPE_AP;       nodes[0].ctrl_ptr = ap_obj; nodes[0].ctrl_cntrl = &ap_c; nodes[0].parent = &nodes[1];
    nodes[1].key = UB_RTP_TYPE_BASEBAND; nodes[1].ctrl_ptr = bb_obj; nodes[1].ctrl_cntrl = &bb_c; nodes[1].left = &nodes[0]; nodes[1].is_black = 1;
    ub_ctrl_map_t map = { &nodes[0], &nodes[1], 2 };

    ub_alias_result_t res = {};
    g_rel_calls = 0; g_rel_ptr = nullptr;
    assert(ub_alias_rtp_controllers_raw(&map, mock_release, &res) == UB_ALIAS_APPLIED);
    assert(res.ap_ctrl == ap_obj && res.prev_bb_ctrl == bb_obj && res.released_prev);
    assert(nodes[1].ctrl_ptr == ap_obj && nodes[1].ctrl_cntrl == &ap_c);
    assert(ap_c.shared_owners == 1 && bb_c.shared_owners == -1 && g_rel_calls == 1 && g_rel_ptr == &bb_c);

    /* Idempotent second call */
    assert(ub_alias_rtp_controllers_raw(&map, mock_release, &res) == UB_ALIAS_ALREADY_DONE);
    assert(ap_c.shared_owners == 1 && g_rel_calls == 1);

    /* Fail-closed cases: wrong type, oversize map, cycle, negative owners */
    nodes[1].ctrl_ptr = bad_obj; nodes[1].ctrl_cntrl = &bb_c; bb_c.shared_owners = 0;
    assert(ub_alias_rtp_controllers_raw(&map, mock_release, &res) == UB_ALIAS_INVALID_LAYOUT);
    nodes[1].ctrl_ptr = bb_obj; map.size = 9;
    assert(ub_alias_rtp_controllers_raw(&map, mock_release, &res) == UB_ALIAS_INVALID_LAYOUT);
    map.size = 2; nodes[0].left = &nodes[1]; nodes[0].key = 3; /* cycle */
    assert(ub_alias_rtp_controllers_raw(&map, mock_release, &res) == UB_ALIAS_INVALID_LAYOUT);

    puts("PASS c130b_bb_dylib_test (Belt #1 + exact 24A446 Belt #2 decoders + RB-tree aliaser)");
    return 0;
}
