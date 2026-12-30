/*
 * UniXNUBB.dylib (unixnu_bb.c + unixnu_bb_cxx.cpp):
 * Lightweight arm64e runtime helper for PDX234 iOS 27.0.1 (24A446) CommCenter.
 * Enables AP-side AVConference RTP media stack (kRTPStackTypeAVC) without copying
 * the 40 MiB CommCenter binary or modifying signed on-disk Carrier Bundles:
 *   Belt #1 (CarrierBundle / CommCenter GOT interposition):
 *     - IMSConfig.Media.VoiceOnAP.EnableAPOnlyMode = true
 *     - IMSConfig.Internal.UseAPMediaStack         = true
 *     - IMSConfig.Internal.AllowRTPStackHandover   = false
 *     - sd::IMSSubscriberConfigInterface::shouldUseAPMediaStack(wifi, apOnly, isCS) -> !isCS
 *     - Leaves CarrierBundle signature verification 100% untouched via TLS verify-depth guard.
 *   Belt #2 (Idle cellular updateNetworkServices defense-in-depth, fail-closed):
 *     - Strictly decodes 24A446 libIPTelephony.dylib prologues via dlsym to locate
 *       ims::getQueue() and IPTelephonyManager::instance(), then on ims::getQueue()
 *       aliases RTPManager::m_controllers[Baseband(2)] -> AVCRTPStackController(1)
 *       so cellular 3GPP-NR/E-UTRAN updateNetworkServices (when activeCalls==0) never
 *       switches mediaManager back to Baseband (QMIRTP / MS 0x52).
 *   BSD-Socket Fallback:
 *     - Disables ipTelephony/PSVoiceOnApUseSkywalk via FEATUREFLAGS_DISABLED env +
 *       DYLD_INTERPOSE(_os_feature_enabled_impl) for legacy ifnet pdp_ip1.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef UNIXNU_BB_HOST_TEST
#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <os/log.h>
#include <pthread.h>
#include <ptrauth.h>
#endif

#define UB_IPT_CALL_QUEUE_INSNS  8u
#define UB_IPT_GET_QUEUE_INSNS   10u
#define UB_IPT_SEND_STATUS_INSNS 15u
#define UB_IPT_INSTANCE_INSNS    10u
#define UB_IPT_MAX_SLOT_SPAN     256uLL

#define UB_IPT_MGR_SSM_OFF       0x60u
#define UB_SSM_RTPMGR_OFF        0x48u
#define UB_RTPMGR_CTRL_MAP_OFF   0xb8u
#define UB_CTRL_TYPE_OFF         0x40u
#define UB_RTPMGR_MAX_CTRLS      8u
#define UB_RBTREE_MAX_DEPTH      16u
#define UB_RTP_TYPE_AP           1u
#define UB_RTP_TYPE_BASEBAND     2u

typedef struct ub_shared_cntrl {
    void   *vptr;
    int64_t shared_owners;
    int64_t weak_owners;
} ub_shared_cntrl_t;

typedef struct ub_ctrl_node {
    struct ub_ctrl_node *left;
    struct ub_ctrl_node *right;
    struct ub_ctrl_node *parent;
    uint8_t              is_black;
    uint8_t              pad0[7];
    uint32_t             key;
    uint32_t             pad1;
    void                *ctrl_ptr;
    ub_shared_cntrl_t   *ctrl_cntrl;
} ub_ctrl_node_t;

typedef struct ub_ctrl_map {
    ub_ctrl_node_t *begin_node;
    ub_ctrl_node_t *root;
    size_t          size;
} ub_ctrl_map_t;

typedef enum ub_alias_status {
    UB_ALIAS_NOT_READY = 0,
    UB_ALIAS_APPLIED = 1,
    UB_ALIAS_ALREADY_DONE = 2,
    UB_ALIAS_INVALID_LAYOUT = 3,
} ub_alias_status_t;

typedef struct ub_alias_result {
    ub_alias_status_t status;
    void             *ap_ctrl;
    void             *prev_bb_ctrl;
    bool              released_prev;
} ub_alias_result_t;

static volatile int g_bb_active = -1; /* -1=uninit, 0=inactive, 1=active (CommCenter) */
static _Thread_local uint32_t g_cb_verify_depth = 0u;
static uint32_t g_patch_cnt = 0u;
static uint32_t g_idemp_cnt = 0u;
static uint32_t g_verify_skip_cnt = 0u;
static uint32_t g_should_ap_cnt = 0u;
static uint32_t g_skywalk_ff_cnt = 0u;

static inline bool
unixnu_bb_is_log_milestone(uint32_t n)
{
    return n <= 8u || (n & (n - 1u)) == 0u;
}

static inline bool
unixnu_bb_is_skywalk_ff(const char *domain, const char *feature)
{
    return domain != NULL && feature != NULL &&
           domain[0] == 'i' && feature[0] == 'P' &&
           strcmp(domain, "ipTelephony") == 0 &&
           strcmp(feature, "PSVoiceOnApUseSkywalk") == 0;
}

static inline bool
unixnu_bb_decide_ap_media(bool active, bool is_wifi, bool is_ap_only, bool is_cs,
                          bool (*orig_fn)(bool, bool, bool))
{
    if (active) {
        return !is_cs;
    }
    return orig_fn != NULL ? orig_fn(is_wifi, is_ap_only, is_cs) : false;
}

void
unixnu_bb_verify_enter(void)
{
    if (g_cb_verify_depth < UINT32_MAX) {
        ++g_cb_verify_depth;
    }
}

void
unixnu_bb_verify_leave(void)
{
    if (g_cb_verify_depth > 0u) {
        --g_cb_verify_depth;
    }
}

bool
unixnu_bb_in_verify(void)
{
    return g_cb_verify_depth > 0u;
}

/* ---- ARM64 prologue decoders & RB-tree aliaser (host-tested with ASan+UBSan) ---- */

static bool
ub_decode_adrp_reg(uint64_t pc, uint32_t insn, uint32_t reg, uint64_t *out_page)
{
    if (out_page == NULL || reg > 30u || (insn & 0x9F00001Fu) != (0x90000000u | reg)) {
        return false;
    }
    uint32_t immlo = (insn >> 29) & 0x3u;
    uint32_t immhi = (insn >> 5) & 0x7FFFFu;
    int32_t imm21 = (int32_t)((immhi << 2) | immlo);
    if ((imm21 & 0x100000) != 0) {
        imm21 |= ~0x1FFFFF;
    }
    int64_t delta = ((int64_t)imm21) << 12;
    uint64_t base = pc & ~0xFFFuLL;
    *out_page = (uint64_t)((int64_t)base + delta);
    return *out_page != 0u;
}

static bool
ub_decode_bl_target(uint64_t pc, uint32_t insn, uint64_t *out_target)
{
    if (out_target == NULL || (insn & 0xFC000000u) != 0x94000000u) {
        return false;
    }
    int32_t imm26 = (int32_t)(insn & 0x03FFFFFFu);
    if ((imm26 & 0x02000000) != 0) {
        imm26 |= ~0x03FFFFFF;
    }
    int64_t delta = ((int64_t)imm26) << 2;
    uint64_t tgt = (uint64_t)((int64_t)pc + delta);
    if (tgt == 0u || (tgt & 3u) != 0u) {
        return false;
    }
    *out_target = tgt;
    return true;
}

static bool
ub_decode_call_on_queue_bl(uint64_t fn_pc, const uint32_t insns[UB_IPT_CALL_QUEUE_INSNS],
                           uint64_t *out_getq_pc)
{
    if (fn_pc == 0u || (fn_pc & 3u) != 0u || insns == NULL || out_getq_pc == NULL) {
        return false;
    }
    if (insns[0] != 0xD503237Fu || insns[1] != 0xD100C3FFu ||
        insns[2] != 0xA9014FF4u || insns[3] != 0xA9027BFDu ||
        insns[4] != 0x910083FDu || insns[5] != 0xAA0003F4u ||
        insns[6] != 0x910023E8u) {
        return false;
    }
    return ub_decode_bl_target(fn_pc + 7u * 4u, insns[7], out_getq_pc);
}

static bool
ub_decode_get_queue_slot(uint64_t fn_pc, const uint32_t insns[UB_IPT_GET_QUEUE_INSNS],
                         uint64_t *out_queue_slot)
{
    uint64_t page = 0u;
    if (fn_pc == 0u || (fn_pc & 3u) != 0u || insns == NULL || out_queue_slot == NULL) {
        return false;
    }
    if (insns[0] != 0xD503237Fu || insns[1] != 0xA9BD57F6u ||
        insns[2] != 0xA9014FF4u || insns[3] != 0xA9027BFDu ||
        insns[4] != 0x910083FDu || insns[5] != 0xAA0803F3u) {
        return false;
    }
    if (!ub_decode_adrp_reg(fn_pc + 6u * 4u, insns[6], 21u, &page)) {
        return false;
    }
    if ((insns[7] & 0xFFC003FFu) != 0xF94002B4u) { /* ldr x20, [x21, #imm*8] */
        return false;
    }
    if ((insns[8] & 0xFF00001Fu) != 0xB4000014u) { /* cbz x20, #fwd */
        return false;
    }
    uint32_t cbz_imm19 = (insns[8] >> 5) & 0x7FFFFu;
    if (cbz_imm19 == 0u || (cbz_imm19 & 0x40000u) != 0u || insns[9] != 0xF9000274u) {
        return false;
    }
    uint64_t slot_off = (uint64_t)(((insns[7] >> 10) & 0xFFFu) * 8u);
    uint64_t slot = page + slot_off;
    if (slot == 0u || (slot & 7u) != 0u) {
        return false;
    }
    *out_queue_slot = slot;
    return true;
}

static bool
ub_decode_send_status_bl(uint64_t fn_pc, const uint32_t insns[UB_IPT_SEND_STATUS_INSNS],
                         uint64_t *out_inst_pc)
{
    if (fn_pc == 0u || (fn_pc & 3u) != 0u || insns == NULL || out_inst_pc == NULL) {
        return false;
    }
    if (insns[0] != 0xD503237Fu || insns[1] != 0xD10243FFu ||
        insns[2] != 0xA9055FF8u || insns[3] != 0xA90657F6u ||
        insns[4] != 0xA9074FF4u || insns[5] != 0xA9087BFDu ||
        insns[6] != 0x910203FDu || insns[7] != 0xAA0403F5u ||
        insns[8] != 0xAA0303F7u || insns[9] != 0xAA0203F3u ||
        insns[10] != 0xAA0103F4u || insns[11] != 0xAA0003F6u ||
        insns[12] != 0x910083E8u || insns[14] != 0xF94013E0u) {
        return false;
    }
    return ub_decode_bl_target(fn_pc + 13u * 4u, insns[13], out_inst_pc);
}

static bool
ub_decode_instance_slot(uint64_t fn_pc, const uint32_t insns[UB_IPT_INSTANCE_INSNS],
                        uint64_t *out_mgr_slot)
{
    uint64_t page = 0u;
    if (fn_pc == 0u || (fn_pc & 3u) != 0u || insns == NULL || out_mgr_slot == NULL) {
        return false;
    }
    if (insns[0] != 0xD503237Fu || insns[1] != 0xD10183FFu ||
        insns[2] != 0xA90357F6u || insns[3] != 0xA9044FF4u ||
        insns[4] != 0xA9057BFDu || insns[5] != 0x910143FDu ||
        insns[6] != 0xAA0803F3u) {
        return false;
    }
    if (!ub_decode_adrp_reg(fn_pc + 7u * 4u, insns[7], 21u, &page)) {
        return false;
    }
    if ((insns[8] & 0xFFC003FFu) != 0xF94002A8u) { /* ldr x8, [x21, #imm*8] */
        return false;
    }
    if ((insns[9] & 0xFF00001Fu) != 0xB5000008u) { /* cbnz x8, #fwd */
        return false;
    }
    uint32_t cbnz_imm19 = (insns[9] >> 5) & 0x7FFFFu;
    if (cbnz_imm19 == 0u || (cbnz_imm19 & 0x40000u) != 0u) {
        return false;
    }
    uint64_t slot_off = (uint64_t)(((insns[8] >> 10) & 0xFFFu) * 8u);
    uint64_t slot = page + slot_off;
    if (slot == 0u || (slot & 7u) != 0u) {
        return false;
    }
    *out_mgr_slot = slot;
    return true;
}

static bool
ub_validate_slot_pair(uint64_t mgr_slot, uint64_t queue_slot)
{
    if (mgr_slot == 0u || queue_slot == 0u || (mgr_slot & 7u) != 0u || (queue_slot & 7u) != 0u) {
        return false;
    }
    return queue_slot > mgr_slot && (queue_slot - mgr_slot) <= UB_IPT_MAX_SLOT_SPAN;
}

static ub_ctrl_node_t *
ub_ctrl_map_find(const ub_ctrl_map_t *map, uint32_t key, bool *out_corrupt)
{
    if (out_corrupt != NULL) {
        *out_corrupt = false;
    }
    if (map == NULL || map->root == NULL) {
        return NULL;
    }
    ub_ctrl_node_t *cur = map->root;
    for (uint32_t depth = 0u; depth < UB_RBTREE_MAX_DEPTH && cur != NULL; depth++) {
        if (((uintptr_t)cur & 7u) != 0u) {
            if (out_corrupt != NULL) *out_corrupt = true;
            return NULL;
        }
        if (cur->key == key) {
            return cur;
        }
        cur = (key < cur->key) ? cur->left : cur->right;
    }
    if (cur != NULL && out_corrupt != NULL) {
        *out_corrupt = true;
    }
    return NULL;
}

static ub_alias_status_t
ub_alias_rtp_controllers_raw(ub_ctrl_map_t *map, void (*release_fn)(void *),
                             ub_alias_result_t *out)
{
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
        out->status = UB_ALIAS_NOT_READY;
    }
    if (map == NULL) {
        return UB_ALIAS_NOT_READY;
    }
    if (map->size > UB_RTPMGR_MAX_CTRLS) {
        if (out != NULL) out->status = UB_ALIAS_INVALID_LAYOUT;
        return UB_ALIAS_INVALID_LAYOUT;
    }
    if (map->root == NULL || map->size < 2u) {
        return UB_ALIAS_NOT_READY;
    }

    bool corrupt_ap = false, corrupt_bb = false;
    ub_ctrl_node_t *node_ap = ub_ctrl_map_find(map, UB_RTP_TYPE_AP, &corrupt_ap);
    ub_ctrl_node_t *node_bb = ub_ctrl_map_find(map, UB_RTP_TYPE_BASEBAND, &corrupt_bb);
    if (corrupt_ap || corrupt_bb) {
        if (out != NULL) out->status = UB_ALIAS_INVALID_LAYOUT;
        return UB_ALIAS_INVALID_LAYOUT;
    }
    if (node_ap == NULL || node_bb == NULL) {
        return UB_ALIAS_NOT_READY;
    }

    void *ap_ptr = node_ap->ctrl_ptr;
    ub_shared_cntrl_t *ap_cntrl = node_ap->ctrl_cntrl;
    void *bb_ptr = node_bb->ctrl_ptr;
    ub_shared_cntrl_t *bb_cntrl = node_bb->ctrl_cntrl;
    if (ap_ptr == NULL || ap_cntrl == NULL || bb_ptr == NULL || bb_cntrl == NULL ||
        ((uintptr_t)ap_ptr & 7u) != 0u || ((uintptr_t)ap_cntrl & 7u) != 0u ||
        ((uintptr_t)bb_ptr & 7u) != 0u || ((uintptr_t)bb_cntrl & 7u) != 0u) {
        if (out != NULL) out->status = UB_ALIAS_INVALID_LAYOUT;
        return UB_ALIAS_INVALID_LAYOUT;
    }

    uint32_t ap_type = *(const uint32_t *)((const uint8_t *)ap_ptr + UB_CTRL_TYPE_OFF);
    uint32_t bb_type = *(const uint32_t *)((const uint8_t *)bb_ptr + UB_CTRL_TYPE_OFF);
    if (ap_type != UB_RTP_TYPE_AP) {
        if (out != NULL) out->status = UB_ALIAS_INVALID_LAYOUT;
        return UB_ALIAS_INVALID_LAYOUT;
    }
    if (bb_ptr == ap_ptr && bb_cntrl == ap_cntrl) {
        if (out != NULL) {
            out->status = UB_ALIAS_ALREADY_DONE;
            out->ap_ctrl = ap_ptr;
            out->prev_bb_ctrl = bb_ptr;
        }
        return UB_ALIAS_ALREADY_DONE;
    }
    if (bb_type != UB_RTP_TYPE_BASEBAND) {
        if (out != NULL) out->status = UB_ALIAS_INVALID_LAYOUT;
        return UB_ALIAS_INVALID_LAYOUT;
    }

    int64_t ap_owners = __atomic_load_n(&ap_cntrl->shared_owners, __ATOMIC_ACQUIRE);
    int64_t bb_owners = __atomic_load_n(&bb_cntrl->shared_owners, __ATOMIC_ACQUIRE);
    if (ap_owners < 0 || ap_owners == INT64_MAX || bb_owners < 0) {
        if (out != NULL) out->status = UB_ALIAS_INVALID_LAYOUT;
        return UB_ALIAS_INVALID_LAYOUT;
    }

    (void)__atomic_fetch_add(&ap_cntrl->shared_owners, 1, __ATOMIC_RELAXED);
    node_bb->ctrl_ptr = ap_ptr;
    node_bb->ctrl_cntrl = ap_cntrl;

    bool released = false;
    if (release_fn != NULL) {
        release_fn(bb_cntrl);
        released = true;
    }

    if (out != NULL) {
        out->status = UB_ALIAS_APPLIED;
        out->ap_ctrl = ap_ptr;
        out->prev_bb_ctrl = bb_ptr;
        out->released_prev = released;
    }
    return UB_ALIAS_APPLIED;
}

#ifndef UNIXNU_BB_HOST_TEST

static volatile uintptr_t *g_ims_queue_slot = NULL;
static volatile uintptr_t *g_ipt_mgr_slot = NULL;
static void (*g_release_shared_fn)(void *) = NULL;
static int g_rtp_guard_ready = 0;
static int g_rtp_alias_done = 0;
static int g_rtp_check_queued = 0;
static int g_rtp_burst_active = 0;

static const uint32_t k_ub_rtp_burst_delays_ms[] = {
    50u, 100u, 200u, 400u, 800u, 1500u, 3000u, 5000u
};

static bool
unixnu_bb_is_active(void)
{
    int v = __atomic_load_n(&g_bb_active, __ATOMIC_ACQUIRE);
    if (__builtin_expect(v >= 0, 1)) {
        return v != 0;
    }
    const char *prog = getprogname();
    int act = (prog != NULL && strcmp(prog, "CommCenter") == 0) ? 1 : 0;
    __atomic_store_n(&g_bb_active, act, __ATOMIC_RELEASE);
    return act != 0;
}

static void
ub_check_rtp_on_ims_queue(void *ctx)
{
    (void)ctx;
    __atomic_store_n(&g_rtp_check_queued, 0, __ATOMIC_RELEASE);

    if (__atomic_load_n(&g_rtp_guard_ready, __ATOMIC_ACQUIRE) == 0 ||
        __atomic_load_n(&g_rtp_alias_done, __ATOMIC_ACQUIRE) != 0 ||
        g_ipt_mgr_slot == NULL) {
        return;
    }

    uintptr_t mgr_raw = __atomic_load_n(g_ipt_mgr_slot, __ATOMIC_ACQUIRE);
    if (mgr_raw == 0u || (mgr_raw & 7u) != 0u) {
        return;
    }
    uintptr_t ssm_raw = *(const uintptr_t *)(const void *)(mgr_raw + UB_IPT_MGR_SSM_OFF);
    if (ssm_raw == 0u || (ssm_raw & 7u) != 0u) {
        return;
    }
    uintptr_t rtp_raw = *(const uintptr_t *)(const void *)(ssm_raw + UB_SSM_RTPMGR_OFF);
    if (rtp_raw == 0u || (rtp_raw & 7u) != 0u) {
        return;
    }

    ub_ctrl_map_t *ctrl_map = (ub_ctrl_map_t *)(void *)(rtp_raw + UB_RTPMGR_CTRL_MAP_OFF);
    ub_alias_result_t res;
    ub_alias_status_t st = ub_alias_rtp_controllers_raw(ctrl_map, g_release_shared_fn, &res);

    if (st == UB_ALIAS_APPLIED || st == UB_ALIAS_ALREADY_DONE) {
        __atomic_store_n(&g_rtp_alias_done, 1, __ATOMIC_RELEASE);
        os_log(OS_LOG_DEFAULT,
               "UniXNUBB: aliased RTPManager::m_controllers[Baseband(2)] -> AVCRTPStackController status=%u released=%u",
               (unsigned)st, res.released_prev ? 1u : 0u);
    } else if (st == UB_ALIAS_INVALID_LAYOUT) {
        __atomic_store_n(&g_rtp_guard_ready, 0, __ATOMIC_RELEASE);
        os_log(OS_LOG_DEFAULT,
               "UniXNUBB: RTPManager::m_controllers layout mismatch (fail-closed, Belt #1 active)");
    }
}

static void
ub_enqueue_rtp_check_if_ready(void)
{
    if (g_ims_queue_slot == NULL) {
        return;
    }
    uintptr_t q_raw = __atomic_load_n(g_ims_queue_slot, __ATOMIC_ACQUIRE);
    if (q_raw == 0u || (q_raw & 7u) != 0u) {
        return;
    }
    int expected = 0;
    if (!__atomic_compare_exchange_n(&g_rtp_check_queued, &expected, 1, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        return;
    }
    dispatch_async_f((dispatch_queue_t)(void *)q_raw, NULL, ub_check_rtp_on_ims_queue);
}

static void
ub_rtp_burst_step(void *ctx)
{
    size_t step = (size_t)(uintptr_t)ctx;
    size_t nsteps = sizeof(k_ub_rtp_burst_delays_ms) / sizeof(k_ub_rtp_burst_delays_ms[0]);

    if (__atomic_load_n(&g_rtp_guard_ready, __ATOMIC_ACQUIRE) == 0 ||
        __atomic_load_n(&g_rtp_alias_done, __ATOMIC_ACQUIRE) != 0) {
        __atomic_store_n(&g_rtp_burst_active, 0, __ATOMIC_RELEASE);
        return;
    }

    ub_enqueue_rtp_check_if_ready();

    if (step < nsteps && __atomic_load_n(&g_rtp_alias_done, __ATOMIC_ACQUIRE) == 0) {
        int64_t delay_ns = (int64_t)k_ub_rtp_burst_delays_ms[step] * (int64_t)NSEC_PER_MSEC;
        dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, delay_ns),
                         dispatch_get_global_queue(QOS_CLASS_UTILITY, 0),
                         (void *)(uintptr_t)(step + 1u), ub_rtp_burst_step);
    } else {
        __atomic_store_n(&g_rtp_burst_active, 0, __ATOMIC_RELEASE);
    }
}

static void
ub_maybe_nudge_rtp_guard(bool kick_burst)
{
    if (__builtin_expect(__atomic_load_n(&g_rtp_guard_ready, __ATOMIC_ACQUIRE) == 0 ||
                         __atomic_load_n(&g_rtp_alias_done, __ATOMIC_ACQUIRE) != 0, 1)) {
        return;
    }
    ub_enqueue_rtp_check_if_ready();
    if (kick_burst) {
        int expected = 0;
        if (__atomic_compare_exchange_n(&g_rtp_burst_active, &expected, 1, false,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            int64_t delay_ns = (int64_t)k_ub_rtp_burst_delays_ms[0] * (int64_t)NSEC_PER_MSEC;
            dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, delay_ns),
                             dispatch_get_global_queue(QOS_CLASS_UTILITY, 0),
                             (void *)(uintptr_t)1u, ub_rtp_burst_step);
        }
    }
}

static void
ub_init_ipt_rtp_guard(void)
{
    void *sym_callq = dlsym(RTLD_DEFAULT, "_ZN16IMSClientManager14callOnImsQueueEU13block_pointerFvvE");
    void *sym_sendst = dlsym(RTLD_DEFAULT, "_ZN14IMSCallManager21sendCallStatusRequestERKNSt3__112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE13UacCallStatusbb");
    if (sym_callq == NULL || sym_sendst == NULL) {
        os_log(OS_LOG_DEFAULT, "UniXNUBB: libIPTelephony symbols unavailable (Belt #1 active)");
        return;
    }

    uintptr_t callq_pc = (uintptr_t)ptrauth_strip(sym_callq, ptrauth_key_function_pointer);
    uint32_t callq_insns[UB_IPT_CALL_QUEUE_INSNS];
    memcpy(callq_insns, (const void *)callq_pc, sizeof(callq_insns));
    uint64_t getq_pc = 0u;
    if (!ub_decode_call_on_queue_bl((uint64_t)callq_pc, callq_insns, &getq_pc)) {
        os_log(OS_LOG_DEFAULT, "UniXNUBB: callOnImsQueue prologue mismatch (fail-closed)");
        return;
    }

    uint32_t getq_insns[UB_IPT_GET_QUEUE_INSNS];
    memcpy(getq_insns, (const void *)(uintptr_t)getq_pc, sizeof(getq_insns));
    uint64_t queue_slot = 0u;
    if (!ub_decode_get_queue_slot(getq_pc, getq_insns, &queue_slot)) {
        os_log(OS_LOG_DEFAULT, "UniXNUBB: ims::getQueue prologue mismatch (fail-closed)");
        return;
    }

    uintptr_t sendst_pc = (uintptr_t)ptrauth_strip(sym_sendst, ptrauth_key_function_pointer);
    uint32_t sendst_insns[UB_IPT_SEND_STATUS_INSNS];
    memcpy(sendst_insns, (const void *)sendst_pc, sizeof(sendst_insns));
    uint64_t inst_pc = 0u;
    if (!ub_decode_send_status_bl((uint64_t)sendst_pc, sendst_insns, &inst_pc)) {
        os_log(OS_LOG_DEFAULT, "UniXNUBB: sendCallStatusRequest prologue mismatch (fail-closed)");
        return;
    }

    uint32_t inst_insns[UB_IPT_INSTANCE_INSNS];
    memcpy(inst_insns, (const void *)(uintptr_t)inst_pc, sizeof(inst_insns));
    uint64_t mgr_slot = 0u;
    if (!ub_decode_instance_slot(inst_pc, inst_insns, &mgr_slot)) {
        os_log(OS_LOG_DEFAULT, "UniXNUBB: IPTelephonyManager::instance prologue mismatch (fail-closed)");
        return;
    }

    if (!ub_validate_slot_pair(mgr_slot, queue_slot)) {
        os_log(OS_LOG_DEFAULT, "UniXNUBB: libIPTelephony slot span invalid (fail-closed)");
        return;
    }

    void *sym_rel = dlsym(RTLD_DEFAULT, "_ZNSt3__119__shared_weak_count16__release_sharedEv");
    typedef void (*rel_shared_fn_t)(void *);
    g_release_shared_fn = (rel_shared_fn_t)sym_rel;
    g_ims_queue_slot = (volatile uintptr_t *)(uintptr_t)queue_slot;
    g_ipt_mgr_slot = (volatile uintptr_t *)(uintptr_t)mgr_slot;
    __atomic_store_n(&g_rtp_guard_ready, 1, __ATOMIC_RELEASE);

    os_log(OS_LOG_DEFAULT, "UniXNUBB: Belt #2 ipt rtp guard armed span=0x%llx rel=%d",
           (unsigned long long)(queue_slot - mgr_slot), g_release_shared_fn != NULL ? 1 : 0);
    ub_maybe_nudge_rtp_guard(true);
}

static bool
unixnu_bb_ims_already_patched(CFDictionaryRef ims)
{
    CFTypeRef media = CFDictionaryGetValue(ims, CFSTR("Media"));
    if (media == NULL || CFGetTypeID(media) != CFDictionaryGetTypeID()) {
        return false;
    }
    CFTypeRef voap = CFDictionaryGetValue((CFDictionaryRef)media, CFSTR("VoiceOnAP"));
    if (voap == NULL || CFGetTypeID(voap) != CFDictionaryGetTypeID()) {
        return false;
    }
    if (CFDictionaryGetValue((CFDictionaryRef)voap, CFSTR("EnableAPOnlyMode")) != kCFBooleanTrue) {
        return false;
    }
    CFTypeRef internal = CFDictionaryGetValue(ims, CFSTR("Internal"));
    if (internal == NULL || CFGetTypeID(internal) != CFDictionaryGetTypeID()) {
        return false;
    }
    if (CFDictionaryGetValue((CFDictionaryRef)internal, CFSTR("UseAPMediaStack")) != kCFBooleanTrue) {
        return false;
    }
    if (CFDictionaryGetValue((CFDictionaryRef)internal, CFSTR("AllowRTPStackHandover")) != kCFBooleanFalse) {
        return false;
    }
    return true;
}

static CFMutableDictionaryRef
unixnu_bb_clone_or_create_subdict(CFDictionaryRef parent, CFStringRef key)
{
    CFTypeRef existing = CFDictionaryGetValue(parent, key);
    if (existing != NULL && CFGetTypeID(existing) == CFDictionaryGetTypeID()) {
        return CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, (CFDictionaryRef)existing);
    }
    return CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
                                     &kCFTypeDictionaryKeyCallBacks,
                                     &kCFTypeDictionaryValueCallBacks);
}

CFTypeRef
unixnu_bb_patch_ims_config_plist(CFTypeRef plist, const char *src)
{
    if (__builtin_expect(plist == NULL || !unixnu_bb_is_active(), 1)) {
        return plist;
    }
    if (__builtin_expect(g_cb_verify_depth > 0u, 0)) {
        uint32_t c = __atomic_add_fetch(&g_verify_skip_cnt, 1u, __ATOMIC_RELAXED);
        if (unixnu_bb_is_log_milestone(c)) {
            os_log(OS_LOG_DEFAULT, "UniXNUBB: skip IMSConfig patch during verify src=%{public}s depth=%u cnt=%u",
                   src ? src : "?", (unsigned)g_cb_verify_depth, c);
        }
        return plist;
    }
    if (CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
        return plist;
    }

    CFDictionaryRef root = (CFDictionaryRef)plist;
    CFTypeRef orig_ims = CFDictionaryGetValue(root, CFSTR("IMSConfig"));
    if (orig_ims == NULL || CFGetTypeID(orig_ims) != CFDictionaryGetTypeID()) {
        return plist;
    }

    if (unixnu_bb_ims_already_patched((CFDictionaryRef)orig_ims)) {
        __atomic_fetch_add(&g_idemp_cnt, 1u, __ATOMIC_RELAXED);
        return plist;
    }

    CFMutableDictionaryRef root_mut = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, root);
    if (root_mut == NULL) {
        return plist;
    }
    CFMutableDictionaryRef ims_mut = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, (CFDictionaryRef)orig_ims);
    if (ims_mut == NULL) {
        CFRelease(root_mut);
        return plist;
    }
    CFMutableDictionaryRef media_mut = unixnu_bb_clone_or_create_subdict(ims_mut, CFSTR("Media"));
    CFMutableDictionaryRef voap_mut = media_mut != NULL
        ? unixnu_bb_clone_or_create_subdict(media_mut, CFSTR("VoiceOnAP"))
        : NULL;
    CFMutableDictionaryRef int_mut = unixnu_bb_clone_or_create_subdict(ims_mut, CFSTR("Internal"));

    if (media_mut == NULL || voap_mut == NULL || int_mut == NULL) {
        if (int_mut != NULL) CFRelease(int_mut);
        if (voap_mut != NULL) CFRelease(voap_mut);
        if (media_mut != NULL) CFRelease(media_mut);
        CFRelease(ims_mut);
        CFRelease(root_mut);
        return plist;
    }

    CFDictionarySetValue(voap_mut, CFSTR("EnableAPOnlyMode"), kCFBooleanTrue);
    CFDictionarySetValue(media_mut, CFSTR("VoiceOnAP"), voap_mut);
    CFRelease(voap_mut);
    CFDictionarySetValue(ims_mut, CFSTR("Media"), media_mut);
    CFRelease(media_mut);

    CFDictionarySetValue(int_mut, CFSTR("UseAPMediaStack"), kCFBooleanTrue);
    CFDictionarySetValue(int_mut, CFSTR("AllowRTPStackHandover"), kCFBooleanFalse);
    CFDictionarySetValue(ims_mut, CFSTR("Internal"), int_mut);
    CFRelease(int_mut);

    CFDictionarySetValue(root_mut, CFSTR("IMSConfig"), ims_mut);
    CFRelease(ims_mut);

    /* Transfer caller's +1 ownership from plist to root_mut */
    CFRelease(plist);

    uint32_t cnt = __atomic_add_fetch(&g_patch_cnt, 1u, __ATOMIC_RELAXED);
    if (unixnu_bb_is_log_milestone(cnt)) {
        os_log(OS_LOG_DEFAULT,
               "UniXNUBB: patched IMSConfig src=%{public}s cnt=%u UseAPMediaStack=true EnableAPOnlyMode=true AllowRTPStackHandover=false",
               src ? src : "?", cnt);
    }
    ub_maybe_nudge_rtp_guard(true);
    return root_mut;
}

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static const struct { \
        const void *replacement; \
        const void *replacee; \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(uintptr_t)&_replacement, \
        (const void *)(uintptr_t)&_replacee \
    };

static CFPropertyListRef
ub_CFPropertyListCreateWithData(CFAllocatorRef allocator, CFDataRef data, CFOptionFlags options,
                                CFPropertyListFormat *format, CFErrorRef *error)
{
    CFPropertyListRef pl = CFPropertyListCreateWithData(allocator, data, options, format, error);
    return unixnu_bb_patch_ims_config_plist(pl, "CFPropertyListCreateWithData");
}
DYLD_INTERPOSE(ub_CFPropertyListCreateWithData, CFPropertyListCreateWithData)

static CFPropertyListRef
ub_CFPropertyListCreateWithStream(CFAllocatorRef allocator, CFReadStreamRef stream, CFIndex streamLength,
                                  CFOptionFlags options, CFPropertyListFormat *format, CFErrorRef *error)
{
    CFPropertyListRef pl = CFPropertyListCreateWithStream(allocator, stream, streamLength, options, format, error);
    return unixnu_bb_patch_ims_config_plist(pl, "CFPropertyListCreateWithStream");
}
DYLD_INTERPOSE(ub_CFPropertyListCreateWithStream, CFPropertyListCreateWithStream)

extern bool orig_shouldUseAPMediaStack(bool isWifi, bool isAPOnly, bool isCS)
    __asm__("__ZN2sd28IMSSubscriberConfigInterface21shouldUseAPMediaStackEbbb");

static bool
ub_shouldUseAPMediaStack(bool isWifi, bool isAPOnly, bool isCS)
{
    bool active = unixnu_bb_is_active();
    bool res = unixnu_bb_decide_ap_media(active, isWifi, isAPOnly, isCS, orig_shouldUseAPMediaStack);
    if (active) {
        uint32_t cnt = __atomic_add_fetch(&g_should_ap_cnt, 1u, __ATOMIC_RELAXED);
        if (unixnu_bb_is_log_milestone(cnt)) {
            os_log(OS_LOG_DEFAULT, "UniXNUBB: shouldUseAPMediaStack(wifi=%d apOnly=%d cs=%d) -> %d cnt=%u",
                   (int)isWifi, (int)isAPOnly, (int)isCS, (int)res, cnt);
        }
        ub_maybe_nudge_rtp_guard(true);
    }
    return res;
}
DYLD_INTERPOSE(ub_shouldUseAPMediaStack, orig_shouldUseAPMediaStack)

extern bool orig_os_feature_enabled_impl(const char *domain, const char *feature)
    __asm__("__os_feature_enabled_impl");

static bool
ub_os_feature_enabled_impl(const char *domain, const char *feature)
{
    if (unixnu_bb_is_active()) {
        ub_maybe_nudge_rtp_guard(false);
        if (unixnu_bb_is_skywalk_ff(domain, feature)) {
            uint32_t cnt = __atomic_add_fetch(&g_skywalk_ff_cnt, 1u, __ATOMIC_RELAXED);
            if (unixnu_bb_is_log_milestone(cnt)) {
                os_log(OS_LOG_DEFAULT, "UniXNUBB: os_feature_enabled(ipTelephony/PSVoiceOnApUseSkywalk) -> 0 cnt=%u", cnt);
            }
            return false;
        }
    }
    return orig_os_feature_enabled_impl(domain, feature);
}
DYLD_INTERPOSE(ub_os_feature_enabled_impl, orig_os_feature_enabled_impl)

__attribute__((constructor))
static void
unixnu_bb_ctor(void)
{
    bool act = unixnu_bb_is_active();
    if (act) {
        setenv("FEATUREFLAGS_DISABLED", "ipTelephony/PSVoiceOnApUseSkywalk", 0);
        os_log(OS_LOG_DEFAULT,
               "UniXNUBB: loaded in CommCenter UseAPMediaStack=true EnableAPOnlyMode=true AllowRTPStackHandover=false PSVoiceOnApUseSkywalk=false");
        ub_init_ipt_rtp_guard();
    }
}

#endif /* !UNIXNU_BB_HOST_TEST */
