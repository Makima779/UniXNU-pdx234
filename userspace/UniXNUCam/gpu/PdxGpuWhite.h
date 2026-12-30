#pragma once
// c38: which white balance the GPU picture gets. measure() wants green 25 steps above black and finds nothing in a dark room; the CPU converter's
// pdx_raw_balance() is content with 12 and runs on every picture anyway. Plain C++ without Metal, so tests/white.cpp runs the same lines.
// Both scale green to 1 here. Each picture moves an eighth of the way, and the other source takes over only after kWhiteHold pictures in a row,
// so neither a hand-over nor a scene at the limit of measure() shows as a jump.
#include <cmath>
#include <cstdint>
enum : uint32_t { PDX_WHITE_NONE = 0, PDX_WHITE_GPU, PDX_WHITE_CPU };
static const uint32_t kWhiteHold = 15, kWhiteStart = 10;     // pictures; in the first ten the exposure still settles: take what comes as it is
struct PdxWhiteTrack { float r, b; uint32_t from, run, age; };
static inline void pdx_white_begin(PdxWhiteTrack *t, float r, float b) { *t = PdxWhiteTrack{r, b, PDX_WHITE_NONE, 0u, 0u}; }
// The same bounds as at the end of measure().
static inline void pdx_white_bound(float *r, float *b) {
    const auto to = [](float v, float lo, float hi) { return v < lo ? lo : v > hi ? hi : v; };
    const float temp = to(sqrtf(*r / *b), .68f, 1.55f), tint = to(sqrtf(*r * *b), .95f, 2.3f);
    *r = to(1.012f * tint * temp, .86f, 3.1f);
    *b = to(.99f * tint / temp, .86f, 3.1f);
}
// gpuR/gpuB from measure(), 1/1: nothing found. cpu: r, g, b of PdxRawBalance; valid: measured in this session; fresh: in this picture.
static inline void pdx_white_next(PdxWhiteTrack *t, float gpuR, float gpuB, const float cpu[3], bool valid, bool fresh) {
    float r = gpuR, b = gpuB;
    uint32_t from = PDX_WHITE_NONE;
    if (t->age < 1000000u) ++t->age;
    valid = valid && cpu[0] > 0.f && cpu[1] > 0.f && cpu[2] > 0.f;
    if (!(gpuR == 1.f && gpuB == 1.f)) from = PDX_WHITE_GPU;
    else if (valid && (fresh || t->from == PDX_WHITE_NONE)) {
        from = PDX_WHITE_CPU;
        r = cpu[0] / cpu[1]; b = cpu[2] / cpu[1];
        pdx_white_bound(&r, &b);
    }
    if (from == PDX_WHITE_NONE) return;                         // keep the last good one, or the default
    if (t->from != from && t->from != PDX_WHITE_NONE && t->age > kWhiteStart && ++t->run < kWhiteHold) return;
    const float a = t->age <= kWhiteStart ? 1.f : .12f;
    t->from = from; t->run = 0u;
    t->r += a * (r - t->r); t->b += a * (b - t->b);
}
// c38: nothing in the picture is bright enough for either of the two. Start from what grey needed in the dark rooms measured (c37: by the light of a screen; the
// front camera's is from c35) and follow the mean of the whole picture as far as it can be trusted: at half a sensor step above black, half.
static const float kUsualWhite[4][2] = {{1.72f, 1.67f}, {2.43f, 1.60f}, {2.24f, 1.65f}, {2.16f, 1.23f}};      // 663 563 888 650
static inline void pdx_white_guess(uint32_t route, const float dark[3], uint32_t cells, float *r, float *b) {
    const float ur = kUsualWhite[route & 3u][0], ub = kUsualWhite[route & 3u][1], g = dark[1];
    *r = ur; *b = ub;
    if ((route == 1u || route == 3u) && cells >= 2000u && g <= .4f) { *r = *b = 1.f; return; }
    if (cells < 2000u || !(g > .15f)) return;
    float mr = g / (dark[0] > g * .25f ? dark[0] : g * .25f), mb = g / (dark[2] > g * .25f ? dark[2] : g * .25f);
    pdx_white_bound(&mr, &mb);
    const float k = g / (g + .5f);
    *r = ur * powf(mr / ur, k); *b = ub * powf(mb / ub, k);
    if ((route == 1u || route == 3u) && g < 1.f) {
        const float t=(g-.4f)/.6f;
        *r=1.f+(*r-1.f)*t; *b=1.f+(*b-1.f)*t;
    }
}
