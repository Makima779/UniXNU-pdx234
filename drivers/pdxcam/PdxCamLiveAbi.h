/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* NM-CAM Live v2: exclusive RAW10 frames, kernel service "PdxCamLive" <-> UniXNUCam.dylib in cameracaptured. All calls are plain scalars
 * in and one fixed structure out; every reply carries its own rc (0 or a negative errno), the call itself only fails for a malformed request. */
#ifndef PDX_CAM_LIVE_ABI_H
#define PDX_CAM_LIVE_ABI_H
#include <stdint.h>

#define PDX_CAM_LIVE_SERVICE     "PdxCamLive"
#define PDX_CAM_LIVE_CLIENT      "PdxCamLiveUserClient"
#define PDX_CAM_LIVE_VERSION     2u
/* START scalar 0 version, scalar 1 lens | options. Switch = STOP then START. */
enum { PDX_FRONT663, PDX_WIDE563, PDX_MAIN888, PDX_TELE650 };
#define PDX_ALLOW_IMX888 0x100u
#define PDX_MAINS60 0x200u

enum {
    PDX_CAM_LIVE_STATUS = 0,        /* in: -              out: PdxCamLiveStatus */
    PDX_CAM_LIVE_START,             /* in: version, route        out: PdxCamLiveStatus; returns before the first frame */
    PDX_CAM_LIVE_STOP,              /* in: -              out: PdxCamLiveStatus; returns once everything is off (or stuck) */
    PDX_CAM_LIVE_TAKE,              /* in: wait ms <= 100 out: PdxCamLiveFrame; the newest frame not yet taken. One at a time */
    PDX_CAM_LIVE_GIVE,              /* in: slot, sequence out: PdxCamLiveStatus */
    PDX_CAM_LIVE_WIRE, /* in: held sequence, Y/RAW score + rescan bit; out: WireReply */
    PDX_CAM_LIVE_SELECTORS
};
typedef struct {
    int32_t rc, position, low, high;
    uint32_t events, epoch, version, checksum, armed, sensor;
} WireReply;
#define PDX_CAM_LIVE_MEMORY      0u /* the only memory type: all buffers, read only */
#define PDX_CAM_LIVE_MAX_WAIT_MS 100u
/* v36: bounded negative exposure bias of the main camera. PDX_LIVE_HAS_EV in status.flip says that the kernel knows it; an older one never sets the
 * bit and refuses a TAKE with anything above the wait. Then every TAKE carries the wish, so it ends with the session or with the first TAKE without:
 *   TAKE scalar 0 = wait ms | (quarter stops below the metered exposure + 1) << 16; 0 there: no wish, frames as before.
 * While a wish or a rest of one is in force, frame.mean holds above its low 16 bits
 *   bits 0-10  metered / applied exposure, 8.8: what really is in the sensor's registers, limits included
 *   bit  11    settled: every row of this frame was exposed so. Clear: still old or already new, the picture has to tell. */
#define PDX_LIVE_HAS_EV      0x80u
#define PDX_LIVE_EV_STEPS    8u         /* -2 EV */
#define PDX_LIVE_EV_SETTLED  0x800u

enum { PDX_CAM_LIVE_OFF = 0, PDX_CAM_LIVE_STARTING, PDX_CAM_LIVE_RUNNING, PDX_CAM_LIVE_STOPPING };

typedef struct PdxCamLiveStatus {
    int32_t  rc;                    /* of this call */
    uint32_t state;
    int32_t  last_rc;               /* how the last stream ended: 0 stopped on request */
    uint32_t stuck;                 /* 1: the last teardown could not finish; no start until CAMHW OFF has worked */
    uint32_t produced, taken, dropped, sessions;
    uint32_t flip;                  /* bit 0 horizontal, bit 1 vertical: what the converter has to apply. c31, bit 8: photos as JPEG. c33, bits 9-27, and c34, bits 28-31: PdxCamEnc.h */
    uint32_t lens, cleanup, all_off;
} PdxCamLiveStatus;

typedef struct PdxCamLiveFrame {
    int32_t  rc;                    /* -11 (EAGAIN): none within the wait, ask again; anything else: the stream is over */
    uint32_t slot, offset, bytes;   /* where in the mapped memory */
    uint32_t width, height, stride; /* RAW10, RGGB, four pixels in five bytes */
    uint32_t black;                 /* level of no light, of 1023 */
    uint32_t mean;                  /* above black, all colours together */
    uint32_t flip;
    uint64_t sequence;
    uint64_t uptime_ns;             /* end of the frame, mach absolute time in ns */
} PdxCamLiveFrame;

#ifdef __cplusplus
#define PDX_CAM_LIVE_SA(c, m) static_assert(c, m)
#else
#define PDX_CAM_LIVE_SA(c, m) _Static_assert(c, m)
#endif
PDX_CAM_LIVE_SA(sizeof(PdxCamLiveStatus) == 48u, "status size");
PDX_CAM_LIVE_SA(sizeof(PdxCamLiveFrame) == 56u && __builtin_offsetof(PdxCamLiveFrame, sequence) == 40u, "frame size");
#endif
