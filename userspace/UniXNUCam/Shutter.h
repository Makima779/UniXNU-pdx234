/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* c38: no movie from a held shutter button in photo mode.
 *
 * CameraUI offers it by the model table alone (AVGQDeviceSupportsMomentCapture, YES for D27). AVCapturePhotoOutput fills
 * availableLivePhotoVideoCodecTypes only for a source that supports Live Photos, which this one does not, so
 * -commitMomentCaptureWithUniqueID:toMovieRecordingWithSettings:delegate: throws for any codec and the app dies.
 * -isLongPressVideoCaptureFromPhotoModeSupported stays YES on purpose: NO also moves every ordinary photo to another capture call and makes a held
 * button a burst. What is set below is what CameraUI itself uses while a phone call forbids movies, plus no drag to the right.
 * Read from CameraUI 24A446; see runs/nm-cam-c38/re. */
#ifndef PDX_CAM_SHUTTER_H
#define PDX_CAM_SHUTTER_H
#include <stdbool.h>
#include <stdint.h>
enum { PDX_HOLD_NOTHING = 0, PDX_HOLD_MOVIE = 1, PDX_HOLD_BURST = 2, PDX_CTM_PHOTO = 1, PDX_CTM_MOVIE = 2 };
/* What -_dynamicShutterSettingsForGraphConfiguration: returns, 0x48 bytes. */
typedef struct PdxShutterSettings {
    uint64_t start_stop;        /* a touch starts, the next one stops */
    uint64_t hold;              /* PDX_HOLD_... */
    uint64_t drag_movie;        /* 1: to the right, locked movie */
    uint64_t drag_burst;        /* 1: to the left */
    uint64_t rest[5];
} PdxShutterSettings;
#ifdef __cplusplus
static_assert(sizeof(PdxShutterSettings) == 0x48, "CAMDynamicShutterSettings");
#else
_Static_assert(sizeof(PdxShutterSettings) == 0x48, "CAMDynamicShutterSettings");
#endif
/* mode 0 is photo. A released button takes the photo however long it was held. */
static inline bool pdx_shutter_no_movie(PdxShutterSettings *s, long long mode) {
    if (mode != 0 || (s->hold != PDX_HOLD_MOVIE && s->drag_movie != 1u)) return false;
    if (s->hold == PDX_HOLD_MOVIE) s->hold = PDX_HOLD_NOTHING;
    s->drag_movie = 0u;
    return true;
}
/* A volume key brings its own hold behaviour. Where the button on the screen has none, it gets none. */
static inline uint64_t pdx_shutter_key(const PdxShutterSettings *s, uint64_t behaviour) {
    return behaviour == PDX_HOLD_MOVIE && s->hold == PDX_HOLD_NOTHING ? (uint64_t)PDX_HOLD_NOTHING : behaviour;
}
#endif
