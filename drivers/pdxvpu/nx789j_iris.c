/* PDX234 offline protocol candidate. The following upstream comments describe NX789J only. */
/*
 * Character device /dev/redwood-iris for SM8750 Iris VPU v3.5 (encode + decode).
 * Registration and open() perform zero hardware or firmware accesses; hardware
 * bring-up runs lazily on OPEN_SESSION under iris_lock.
 */
#ifndef NX789J_IRIS_HOST_TEST
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/thread_call.h>
#include <libkern/libkern.h>
#include <miscfs/devfs/devfs.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/ioccom.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#endif

#include "nx789j_iris_private.h"

#include "backend.h"
#include "pdx_vpu_fastwake_core.h"
struct iris_controller g_iris;

#ifndef NX789J_IRIS_HOST_TEST
static LCK_GRP_DECLARE(iris_lck_grp, "pdx-iris");
static LCK_MTX_DECLARE(iris_lock, &iris_lck_grp);
static LCK_MTX_DECLARE(scm_lock, &iris_lck_grp);     /* one secure-world call at a time: PAS (AdspProbe), fingerprint, VPU */
void pdx_scm_enter(void);
void pdx_scm_exit(void);
void pdx_scm_enter(void) { lck_mtx_lock(&scm_lock); }
void pdx_scm_exit(void) { lck_mtx_unlock(&scm_lock); }
extern int pdx_raise(void);
extern int pdx_vpu_arm(unsigned);
int pdx_arm(unsigned level);
int pdx_arm(unsigned level) { lck_mtx_lock(&iris_lock); int rc = pdx_vpu_arm(level); lck_mtx_unlock(&iris_lock); return rc; }

static void
iris_lock_acquire(void)
{
	lck_mtx_lock(&iris_lock);
}

static void
iris_lock_release(void)
{
	lck_mtx_unlock(&iris_lock);
}

/* Owner is a per-connection generation, released explicitly by clientDied. */
static bool iris_pid_alive(int owner) {return owner>0;}

extern volatile uint32_t native_legacy_display_sleeping __attribute__((weak_import));
extern int pdx_vpu_off(void);
static uint32_t iris_active_session_count(void);

static struct pdx_vpu_standby_state g_vpu_standby;
static thread_call_t g_vpu_idle_call;
static thread_call_t g_vpu_sleep_call;
static volatile uint32_t g_vpu_standby_armed;
static volatile uint32_t g_vpu_disp_sleeping;

static int pdx_vpu_display_is_sleeping(void) {
    if (__atomic_load_n(&g_vpu_disp_sleeping, __ATOMIC_ACQUIRE) != 0u) return 1;
    if (&native_legacy_display_sleeping &&
        __atomic_load_n(&native_legacy_display_sleeping, __ATOMIC_ACQUIRE) != 0u) return 1;
    return 0;
}

static void pdx_vpu_idle_callout(thread_call_param_t p0, thread_call_param_t p1) {
    (void)p1;
    uint64_t fired_gen = (uint64_t)(uintptr_t)p0;
    iris_lock_acquire();
    if (pdx_vpu_timer_should_shutdown(&g_vpu_standby, fired_gen, iris_active_session_count())) {
        __atomic_store_n(&g_vpu_standby_armed, 0u, __ATOMIC_RELEASE);
        (void)pdx_shutdown();
    } else if (!g_vpu_standby.armed) {
        __atomic_store_n(&g_vpu_standby_armed, 0u, __ATOMIC_RELEASE);
    }
    iris_lock_release();
}

static void pdx_vpu_sleep_callout(thread_call_param_t p0, thread_call_param_t p1) {
    (void)p0;
    (void)p1;
    iris_lock_acquire();
    if (g_vpu_idle_call) (void)thread_call_cancel(g_vpu_idle_call);
    __atomic_store_n(&g_vpu_standby_armed, 0u, __ATOMIC_RELEASE);
    if (pdx_vpu_sleep_should_shutdown(&g_vpu_standby, iris_active_session_count(), pdx_vpu_is_powered())) {
        (void)pdx_shutdown();
    }
    iris_lock_release();
}

static void pdx_vpu_standby_ensure_calls_locked(void) {
    if (!g_vpu_idle_call) {
        g_vpu_idle_call = thread_call_allocate(pdx_vpu_idle_callout, NULL);
    }
    if (!g_vpu_sleep_call) {
        thread_call_t sc = thread_call_allocate(pdx_vpu_sleep_callout, NULL);
        __atomic_store_n(&g_vpu_sleep_call, sc, __ATOMIC_RELEASE);
    }
}

static void pdx_vpu_standby_cancel_locked(void) {
    if (pdx_vpu_standby_cancel(&g_vpu_standby)) {
        __atomic_store_n(&g_vpu_standby_armed, 0u, __ATOMIC_RELEASE);
        if (g_vpu_idle_call) (void)thread_call_cancel(g_vpu_idle_call);
    }
}

static int pdx_vpu_finish_idle_locked(int err) {
    enum pdx_vpu_idle_action act = pdx_vpu_decide_on_idle(
        &g_vpu_standby, PDX_VPU_FASTWAKE, iris_active_session_count(),
        err, err == ETIMEDOUT, g_iris.hw_ready ? 1 : 0, pdx_vpu_is_unhealthy(),
        pdx_vpu_display_is_sleeping(), pdx_vpu_off());
    if (act == PDX_VPU_ACT_ARM_IDLE) {
        pdx_vpu_standby_ensure_calls_locked();
        if (g_vpu_idle_call) {
            uint64_t deadline = 0;
            clock_interval_to_deadline(PDX_VPU_IDLE_HOLD_MS, NSEC_PER_MSEC, &deadline);
            __atomic_store_n(&g_vpu_standby_armed, 1u, __ATOMIC_RELEASE);
            (void)thread_call_enter1_delayed(g_vpu_idle_call, (thread_call_param_t)(uintptr_t)g_vpu_standby.gen, deadline);
            return 0;
        }
        /* Fallback if timer allocation failed: power off safely now. */
        (void)pdx_vpu_standby_cancel(&g_vpu_standby);
        act = PDX_VPU_ACT_SHUTDOWN_NOW;
    }
    if (act == PDX_VPU_ACT_SHUTDOWN_NOW) {
        __atomic_store_n(&g_vpu_standby_armed, 0u, __ATOMIC_RELEASE);
        if (g_vpu_idle_call) (void)thread_call_cancel(g_vpu_idle_call);
        return pdx_shutdown();
    }
    return 0;
}

void pdx_vpu_on_display_sleep(void) {
    __atomic_store_n(&g_vpu_disp_sleeping, 1u, __ATOMIC_RELEASE);
#if PDX_VPU_FASTWAKE
    if (__atomic_load_n(&g_vpu_standby_armed, __ATOMIC_ACQUIRE) != 0u) {
        thread_call_t sc = __atomic_load_n(&g_vpu_sleep_call, __ATOMIC_ACQUIRE);
        if (sc) (void)thread_call_enter(sc);
    }
#endif
}

void pdx_vpu_on_display_wake(void) {
    __atomic_store_n(&g_vpu_disp_sleeping, 0u, __ATOMIC_RELEASE);
}

void pdx_vpu_fastwake_stats(uint32_t out[6]);
void pdx_vpu_fastwake_stats(uint32_t out[6]) {
    if (!out) return;
    out[0] = (uint32_t)PDX_VPU_FASTWAKE;
    out[1] = g_vpu_standby.hot_reuses;
    out[2] = g_vpu_standby.idle_poweroffs;
    out[3] = g_vpu_standby.sleep_poweroffs;
    out[4] = g_vpu_standby.idle_cancels;
    out[5] = pdx_vpu_caps_cache_hits();
}
#endif
static void
iris_reap_dead_pool_entries_locked(void)
{
	if (g_iris.dma_pool_count == 0u) {
		return;
	}
	for (uint32_t i = 0; i < IRIS_DMA_POOL_MAX; i++) {
		if (g_iris.dma_pool[i].in_use &&
		    g_iris.dma_pool[i].owner_pid > 0 &&
		    !iris_pid_alive(g_iris.dma_pool[i].owner_pid)) {
			int dead_pid = g_iris.dma_pool[i].owner_pid;
			iris_dma_pool_purge_pid(dead_pid);
		}
	}
}

static void
iris_reap_dead_sessions(void)
{
	int saved_owner = iris_dma_get_owner_pid();

	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		struct iris_session *s = &g_iris.sessions[i];
		if (!s->active) {
			continue;
		}
		bool dead_owner = (s->owner_pid > 0 && !iris_pid_alive(s->owner_pid));
		bool retry_retained = (s->closing &&
		    (!s->opened || (g_iris.hw_ready && s->close_retries < IRIS_SESSION_CLOSE_MAX_RETRIES)));
		if (dead_owner || retry_retained) {
			int dead_pid = s->owner_pid;
			iris_say("reaping %s slot=%u pid=%d domain=%u\n",
			    dead_owner ? "orphaned" : "retained-closing",
			    s->session_id, s->owner_pid, s->domain);
			iris_dma_set_owner_pid(0);
			int res = iris_hfi_session_close(s);
			if (res == 0) {
				g_iris.reap_count++;
				memset(s, 0, sizeof(*s));
				if (dead_owner && dead_pid > 0) {
					iris_dma_pool_purge_pid(dead_pid);
				}
			} else {
				if (s->close_retries < 255u) {
					s->close_retries++;
				}
				iris_say("reap retained slot=%u err=%d retries=%u\n",
				    s->session_id, res, (unsigned)s->close_retries);
			}
		}
	}
	iris_reap_dead_pool_entries_locked();
	iris_dma_set_owner_pid(saved_owner);
}

static uint32_t
iris_active_session_count(void)
{
	uint32_t count = 0;

	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		const struct iris_session *s = &g_iris.sessions[i];
		/*
		 * Wave-16/18: do not let a fault-retained closing slot with hw_ready==false
		 * pin RPMh active indefinitely (mirrors Linux qcom-iris runtime PM leak fix).
		 */
		if (s->active && !(s->closing && !g_iris.hw_ready)) {
			count++;
		}
	}
	return count;
}

static uint32_t
iris_calc_active_mc0_bw_kbps_locked(void)
{
	uint64_t total_eff_px = 0ULL;
	uint32_t active = 0u;
	bool need_high = false;

	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		const struct iris_session *s = &g_iris.sessions[i];
		if (!s->active || s->closing) {
			continue;
		}
		if (s->domain == IRIS_DOMAIN_DECODER &&
		    ((s->started_ports & (1u << HFI_PORT_RAW)) != 0u || s->dec_prealloc_hint) &&
		    iris_dec_post_psc_needs_high_bw(s->width, s->height, s->is_10bit)) {
			need_high = true;
		}
		uint32_t fps = (s->domain == IRIS_DOMAIN_ENCODER) ?
		    (s->enc_fps ? s->enc_fps : 30u) :
		    (iris_is_4k_p010(s->width, s->height, s->is_10bit) ? 60u : 30u);
		total_eff_px += iris_session_eff_px_per_sec(s->width, s->height, fps, s->is_10bit);
		active++;
	}
	uint32_t bw = iris_aggregate_mc0_bw_kbps(total_eff_px, active);
	if (need_high && bw < (uint32_t)IRIS_BCM_MC0_BW_HIGH_KBPS) {
		bw = (uint32_t)IRIS_BCM_MC0_BW_HIGH_KBPS;
	}
	return bw;
}

static bool
iris_validate_open_params(const struct iris_session_params *params, int *err_out)
{
	if (params == NULL ||
	    (params->codec_type != IRIS_CODEC_H264 && params->codec_type != IRIS_CODEC_HEVC) ||
	    (params->domain != IRIS_DOMAIN_DECODER && params->domain != IRIS_DOMAIN_ENCODER) ||
	    params->width < IRIS_MIN_DIM || params->width > IRIS_MAX_WIDTH ||
	    params->height < IRIS_MIN_DIM || params->height > IRIS_MAX_HEIGHT ||
	    (params->width & 1u) != 0 || (params->height & 1u) != 0) {
		if (err_out != NULL) *err_out = EINVAL;
		return false;
	}
	if (params->domain == IRIS_DOMAIN_DECODER &&
	    (params->width < IRIS_DEC_MIN_DIM || params->height < IRIS_DEC_MIN_DIM)) {
		if (err_out != NULL) *err_out = EOPNOTSUPP;
		return false;
	}
	if (params->domain == IRIS_DOMAIN_ENCODER) {
		if ((uint64_t)params->width * (uint64_t)params->height > 4096ULL * 2160ULL) {
			if (err_out != NULL) *err_out = EINVAL;
			return false;
		}
		bool want_10bit = ((params->color_full_range & IRIS_COLOR_FLAG_10BIT_P010) != 0u) ||
		    (params->codec_type == IRIS_CODEC_HEVC && params->profile == IRIS_HEVC_PROFILE_MAIN10);
		if (want_10bit && params->codec_type != IRIS_CODEC_HEVC) {
			if (err_out != NULL) *err_out = EOPNOTSUPP;
			return false;
		}
	}
	if (err_out != NULL) *err_out = 0;
	return true;
}

static void
iris_sync_rpmh_activity(void)
{
	if (!g_iris.hw_ready) {
		g_iris.target_mc0_bw_kbps = 0u;
		if (g_iris.rpmh_active) {
			iris_hw_set_rpmh_active(false);
		}
		return;
	}
	uint32_t active = iris_active_session_count();
	if (active == 0u) {
		g_iris.target_mc0_bw_kbps = 0u;
		iris_hw_set_rpmh_active(false);
		return;
	}
	g_iris.target_mc0_bw_kbps = iris_calc_active_mc0_bw_kbps_locked();
	iris_hw_set_rpmh_active(true);
}

int
pdx_disconnect(int pid)
{
	if(pid<=0)return EINVAL;
	int error = 0;

	iris_lock_acquire();
	/* Device close / process exit: bypass DMA pool caching and purge cached mappings to free RAM. */
	iris_dma_set_owner_pid(0);
	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		struct iris_session *s = &g_iris.sessions[i];
		if (!s->active) {
			continue;
		}
		/*
		 * Wave-16/18: when d_close is invoked with p==NULL (pid==0, e.g. vnode reclaim),
		 * NEVER kill live sessions owned by other active processes; only reap dead
		 * owners, owner_pid==0, or retained-closing slots within retry budget.
		 */
		bool dead_owner = (s->owner_pid > 0 && !iris_pid_alive(s->owner_pid));
		bool match = (pid > 0) ?
		    (s->owner_pid == pid || dead_owner) :
		    (s->owner_pid == 0 || dead_owner ||
		     (s->closing && s->close_retries < IRIS_SESSION_CLOSE_MAX_RETRIES));
		if (match) {
			int result = iris_hfi_session_close(s);
			if (result == 0) {
				if (dead_owner) {
					g_iris.reap_count++;
				}
				memset(s, 0, sizeof(*s));
			} else {
				if (s->close_retries < 255u) {
					s->close_retries++;
				}
				if (error == 0) {
					error = result;
				}
				iris_say("device close retained slot=%u error=%d\n", s->session_id, result);
			}
		}
	}
	if (pid > 0) {
		iris_dma_pool_purge_pid(pid);
	}
	iris_reap_dead_pool_entries_locked();
	if (iris_active_session_count() == 0u) {
		iris_dma_pool_purge_all();
	}
	iris_sync_rpmh_activity();
	if (error==ETIMEDOUT) pdx_session_fault();
#ifndef NX789J_IRIS_HOST_TEST
	if (pdx_vpu_finish_idle_locked(error)) error=EIO;
#else
	if ((!iris_active_session_count()||error==ETIMEDOUT||!g_iris.hw_ready)&&pdx_shutdown())error=EIO;
#endif
	iris_lock_release();
	return error;
}

static int
iris_ioctl_get_info(struct iris_device_info *info)
{
	struct iris_device_info out;

	memset(&out, 0, sizeof(out));
	out.version = IRIS_ABI_VERSION;
	out.flags = IRIS_INFO_DEV_PRESENT;
	out.max_width = IRIS_MAX_WIDTH;
	out.max_height = IRIS_MAX_HEIGHT;

	if (iris_hw_probe_firmware()) {
		out.flags |= IRIS_INFO_FW_PRESENT;
#ifdef NX789J_IRIS_HOST_TEST
  out.flags |= IRIS_INFO_ENCODER | IRIS_INFO_DECODER;
#else
  if(pdx_session_allowed(0))out.flags|=IRIS_INFO_DECODER;
  if(pdx_session_allowed(1))out.flags|=IRIS_INFO_ENCODER;
#endif
		out.fw_size = g_iris.fw_size;
		out.codecs_mask = IRIS_CODEC_MASK_H264 | IRIS_CODEC_MASK_HEVC;
	}
	if (g_iris.hw_ready) {
		out.flags |= IRIS_INFO_HW_READY;
	}
	*info = out;
	return 0;
}

static int
iris_ioctl_open_session(struct iris_session_params *params, int pid)
{
	int val_err = 0;
	if (!iris_validate_open_params(params, &val_err)) {
		return val_err;
	}
	#ifndef NX789J_IRIS_HOST_TEST
 (void)pdx_raise();
 if(!pdx_session_allowed(params->domain==IRIS_DOMAIN_ENCODER))return EOPNOTSUPP;
#endif
 if (!iris_hw_ensure_ready()) {
		iris_sync_rpmh_activity();
		return EOPNOTSUPP;
	}

	iris_reap_dead_sessions();

	struct iris_session *slot = NULL;
	uint32_t sid = 0;
	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		if (!g_iris.sessions[i].active) {
			slot = &g_iris.sessions[i];
			sid = i + 1u;
			break;
		}
	}
	if (slot == NULL) {
		return EBUSY;
	}

	memset(slot, 0, sizeof(*slot));
	slot->session_id = sid;
	slot->domain = params->domain;
	slot->codec_type = params->codec_type;
	slot->width = params->width;
	slot->height = params->height;
	slot->owner_pid = pid;
	slot->active = true;

	if (slot->domain == IRIS_DOMAIN_ENCODER) {
		uint32_t fps = params->fps ? params->fps : 30u;
		if (fps > 240u) {
			fps = 240u;
		}
		uint32_t clean_color_flags = params->color_full_range &
		    (IRIS_COLOR_RANGE_FULL | IRIS_COLOR_SPACE_MASK | IRIS_COLOR_FLAG_10BIT_P010);
		if ((params->color_full_range & IRIS_COLOR_FLAG_EXACT_CICP) != 0u) {
			clean_color_flags |= params->color_full_range &
			    (IRIS_COLOR_FLAG_EXACT_CICP | IRIS_COLOR_PRIMARIES_MASK |
			     IRIS_COLOR_TRANSFER_MASK | IRIS_COLOR_MATRIX_MASK);
		}
		bool want_10bit = ((clean_color_flags & IRIS_COLOR_FLAG_10BIT_P010) != 0u) ||
		    (slot->codec_type == IRIS_CODEC_HEVC && params->profile == IRIS_HEVC_PROFILE_MAIN10);
		uint32_t bitrate = params->bitrate_bps;
		if (bitrate == 0) {
			/* Auto target bitrate by resolution, fps & 10-bit HDR10/HLG uplift */
			uint64_t pixels = (uint64_t)slot->width * (uint64_t)slot->height;
			if (pixels >= 3840ULL * 2160ULL) {
				bitrate = fps >= 50u ? 45000000u : 30000000u;
			} else if (pixels >= 1920ULL * 1080ULL) {
				bitrate = fps >= 100u ? 32000000u : (fps >= 50u ? 20000000u : 12000000u);
			} else {
				bitrate = 8000000u;
			}
			if (want_10bit) {
				bitrate = (uint32_t)(((uint64_t)bitrate * 5ULL) / 4ULL);
			}
		}
		if (bitrate < 250000u) {
			bitrate = 250000u;
		}
		if (bitrate > 160000000u) {
			bitrate = 160000000u;
		}
		uint32_t gop = params->gop_frames ? params->gop_frames : fps;
		if (gop > 600u) {
			gop = 600u;
		}
		slot->enc_fps = fps;
		slot->enc_bitrate = bitrate;
		slot->enc_gop = gop;
		slot->enc_rc_mode = params->rc_mode == IRIS_RC_MODE_CBR ? IRIS_RC_MODE_CBR : IRIS_RC_MODE_VBR;
		slot->enc_stage = slot->enc_rc_mode == IRIS_RC_MODE_CBR ? 1u : 2u;
		slot->enc_color_flags = clean_color_flags;
		slot->enc_color_full_range = (clean_color_flags & IRIS_COLOR_RANGE_FULL) ? 1u : 0u;
		slot->enc_profile = params->profile;
		slot->enc_level = params->level;
		slot->is_10bit = want_10bit;
		if (want_10bit) {
			slot->enc_profile = IRIS_HEVC_PROFILE_MAIN10;
			slot->enc_color_flags |= IRIS_COLOR_FLAG_10BIT_P010;
		}
	} else {
		bool dec_10bit = (slot->codec_type == IRIS_CODEC_HEVC) &&
		    (((params->color_full_range & IRIS_COLOR_FLAG_10BIT_P010) != 0u) ||
		     (params->profile == IRIS_HEVC_PROFILE_MAIN10));
		slot->is_10bit = dec_10bit;
		slot->dec_prealloc_hint = iris_dec_should_prealloc_open(slot->codec_type,
		    dec_10bit, params->fps);
	}

	g_iris.target_mc0_bw_kbps = iris_calc_active_mc0_bw_kbps_locked();
	iris_hw_set_rpmh_active(true);

	int err = iris_hfi_session_open(slot);

 if (err != 0) {
  g_iris.last_error = err;
		int cleanup = iris_hfi_session_close(slot);
		if (cleanup == 0) {
			memset(slot, 0, sizeof(*slot));
		} else {
			iris_say("open cleanup retained slot=%u open_err=%d close_err=%d\n", sid, err, cleanup);
		}
		iris_sync_rpmh_activity();
		return cleanup != 0 ? cleanup : err;
	}
	if (slot->domain == IRIS_DOMAIN_ENCODER) {
		g_iris.enc_sessions_opened++;
		if (slot->is_10bit) {
			g_iris.p010_sessions_opened++;
		}
	} else {
		g_iris.dec_sessions_opened++;
	}
	params->session_id = sid;
	return 0;
}

static struct iris_session *
iris_find_session(uint32_t session_id, int pid)
{
	if (session_id == 0 || session_id > IRIS_MAX_SESSIONS) {
		return NULL;
	}
	struct iris_session *s = &g_iris.sessions[session_id - 1u];
	if (!s->active) {
		return NULL;
	}
	if (pid != 0 && s->owner_pid != 0 && s->owner_pid != pid) {
		return NULL;
	}
	return s;
}

#include "metrics.inc"
int
pdx_request(int pid, unsigned long cmd, void *data)
{
	if (data == NULL) {
		switch (cmd) {
		case IRIS_IOC_GET_INFO:
		case IRIS_IOC_OPEN_SESSION:
		case IRIS_IOC_DECODE_FRAME:
		case IRIS_IOC_ENCODE_FRAME:
		case IRIS_IOC_SET_ENC_PARAM:
		case IRIS_IOC_FLUSH_SESSION:
		case IRIS_IOC_CLOSE_SESSION:
			return EINVAL;
		default:
			return ENOTTY;
		}
	}

	if(pid<=0)return EINVAL;
 if(cmd==PDX_STATS||cmd==PDX_STATE){
  memset(data,0,sizeof(struct pdx_stats));
  if(cmd==PDX_STATS)iris_format_stats(data,512);
  else iris_format_diag(data,512);
  return 0;
 }
#ifndef NX789J_IRIS_HOST_TEST
 if(cmd==PDX_DIAG){
  struct pdx_diag *d=(struct pdx_diag *)data;
  iris_lock_acquire();pdx_vpu_standby_cancel_locked();int rc=iris_active_session_count()?EBUSY:pdx_diagnose(d->level,d->result);iris_lock_release();return rc;
 }
#endif
 int err = 0;
	iris_lock_acquire();
	iris_dma_set_owner_pid(pid);
	switch (cmd) {
	case IRIS_IOC_GET_INFO:
#ifndef NX789J_IRIS_HOST_TEST
		pdx_vpu_standby_cancel_locked();
#endif
		(void)pdx_raise();
		err = iris_ioctl_get_info((struct iris_device_info *)data);
		break;
	case IRIS_IOC_OPEN_SESSION:
#ifndef NX789J_IRIS_HOST_TEST
		if (PDX_VPU_FASTWAKE && g_iris.hw_ready && !pdx_vpu_is_unhealthy() && iris_active_session_count() == 0u) {
			g_vpu_standby.hot_reuses++;
		}
		pdx_vpu_standby_cancel_locked();
#endif
		err = iris_ioctl_open_session((struct iris_session_params *)data, pid);
		break;
	case IRIS_IOC_DECODE_FRAME: {
		struct iris_decode_frame *req = (struct iris_decode_frame *)data;
		struct iris_session *s = iris_find_session(req->session_id, pid);
		err = (s != NULL && s->domain == IRIS_DOMAIN_DECODER) ? iris_hfi_decode_frame(s, req) : EINVAL;
		break;
	}
	case IRIS_IOC_ENCODE_FRAME: {
		struct iris_encode_frame *req = (struct iris_encode_frame *)data;
		struct iris_session *s = iris_find_session(req->session_id, pid);
		err = (s != NULL && s->domain == IRIS_DOMAIN_ENCODER) ? iris_hfi_encode_frame(s, req) : EINVAL;
		break;
	}
	case IRIS_IOC_SET_ENC_PARAM: {
		const struct iris_enc_runtime_params *req = (const struct iris_enc_runtime_params *)data;
		struct iris_session *s = iris_find_session(req->session_id, pid);
		err = (s != NULL && s->domain == IRIS_DOMAIN_ENCODER) ?
		    iris_hfi_enc_set_runtime_params(s, req) : EINVAL;
		if (err == 0 && (req->flags & IRIS_ENC_RT_FLAG_SET_FPS) != 0u) {
			iris_sync_rpmh_activity();
		}
		break;
	}
	case IRIS_IOC_FLUSH_SESSION: {
		uint32_t sid = *(const uint32_t *)data;
		struct iris_session *s = iris_find_session(sid, pid);
		err = (s != NULL) ? iris_hfi_session_flush(s) : EINVAL;
		break;
	}
	case IRIS_IOC_CLOSE_SESSION: {
		uint32_t sid = *(const uint32_t *)data;
		struct iris_session *s = iris_find_session(sid, pid);
		if (s == NULL) {
			err = EINVAL;
		} else {
			err = iris_hfi_session_close(s);
			if (err == 0) {
				memset(s, 0, sizeof(*s));
			} else {
				iris_say("ioctl close retained slot=%u error=%d\n", sid, err);
			}
			if (iris_active_session_count() > 0u || g_iris.dma_pool_count > 0u) {
				iris_reap_dead_sessions();
			}
			iris_sync_rpmh_activity();
		}
		break;
	}
	default:
		err = ENOTTY;
		break;
	}
#ifndef NX789J_IRIS_HOST_TEST
 if(err==ETIMEDOUT)pdx_session_fault();
 if(err!=0)g_iris.last_error=err;
 if(cmd==IRIS_IOC_CLOSE_SESSION||cmd==IRIS_IOC_OPEN_SESSION||cmd==IRIS_IOC_GET_INFO||err==ETIMEDOUT||!g_iris.hw_ready){
  if(pdx_vpu_finish_idle_locked(err))err=EIO;
 }
#else
 if (err != 0) {
  g_iris.last_error = err;
		if((err==ETIMEDOUT || !g_iris.hw_ready)&&pdx_shutdown())err=EIO;
	}
#endif
	iris_lock_release();
	return err;
}
