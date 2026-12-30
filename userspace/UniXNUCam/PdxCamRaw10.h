/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* NM-CAM c17: RAW10 (RGGB, four pixels in five bytes) to 420 bi-planar, on the CPU, in plain C that the host tests run unchanged.
 *
 * Per pixel one table look-up does black level, white balance and the sRGB curve; the missing two colours are the mean of the neighbours that
 * have them (bilinear). Values between the steps are 0..4080, sixteen times the 8-bit result. White balance: the mean of everything that could
 * be a grey surface is made grey. No colour matrix: none calibrated for this sensor is known, so colours are paler than the vendor's. */
#ifndef PDX_CAM_RAW10_H
#define PDX_CAM_RAW10_H

#include <math.h>
#include <stdint.h>
#include <string.h>

#define PDX_RAW_MAX_WIDTH 4096u

typedef struct PdxRawImage { const uint8_t *raw; uint32_t width, height, stride, black; } PdxRawImage;     /* width a multiple of 4, height even */
typedef struct PdxRawBalance { float r, g, b; uint32_t valid; } PdxRawBalance;
typedef struct PdxRawTables { uint16_t r[1024], g[1024], b[1024]; } PdxRawTables;
typedef struct PdxNv12 { uint8_t *y, *uv; uint32_t y_stride, uv_stride, width, height; } PdxNv12;

static inline uint32_t pdx_raw_pixel(const PdxRawImage *m, uint32_t x, uint32_t y) {
    const uint8_t *g = m->raw + (size_t)y * m->stride + (size_t)(x >> 2) * 5u;
    return ((uint32_t)g[x & 3u] << 2) | ((g[4] >> (2u * (x & 3u))) & 3u);
}

/* Gains that make the picture's grey-ish part grey, from every 8th cell of 2x2 in both directions; the smallest gain is 1, so that a clipped
 * area stays white. Follows a change by an eighth per frame. Returns the number of cells used; with too few the old gains stay. */
static inline uint32_t pdx_raw_balance(const PdxRawImage *m, PdxRawBalance *w) {
    uint64_t r = 0u, g = 0u, b = 0u;
    uint32_t n = 0u;
    for (uint32_t y = 0u; y + 1u < m->height; y += 16u) for (uint32_t x = 0u; x + 1u < m->width; x += 16u) {
        const uint32_t pr = pdx_raw_pixel(m, x, y), pg = (pdx_raw_pixel(m, x + 1u, y) + pdx_raw_pixel(m, x, y + 1u)) / 2u, pb = pdx_raw_pixel(m, x + 1u, y + 1u);
        if (pr >= 960u || pg >= 960u || pb >= 960u || pg < m->black + 12u) continue;             /* clipped, or nothing but noise */
        const uint32_t vr = pr > m->black ? pr - m->black : 0u, vg = pg - m->black, vb = pb > m->black ? pb - m->black : 0u;
        if (vr * 5u < vg || vb * 5u < vg || vr > vg * 2u || vb > vg * 2u) continue;              /* no lamp makes grey look like that */
        r += vr; g += vg; b += vb; ++n;
    }
    if (!w->valid) { w->r = w->g = w->b = 1.0f; }
    if (n < 64u || !r || !b) return n;
    float gr = (float)g / (float)r, gb = (float)g / (float)b, gg = 1.0f;
    const float low = gr < gb ? (gr < 1.0f ? gr : 1.0f) : (gb < 1.0f ? gb : 1.0f);
    gr /= low; gb /= low; gg /= low;
    const float k = w->valid ? 0.125f : 1.0f;
    w->r += (gr - w->r) * k; w->g += (gg - w->g) * k; w->b += (gb - w->b) * k;
    w->valid = 1u;
    return n;
}

static inline void pdx_raw_table(uint16_t *t, uint32_t black, float gain) {
    for (uint32_t i = 0u; i < 1024u; ++i) {
        float v = i > black ? (float)(i - black) / (float)(1023u - black) * gain : 0.0f;
        if (v > 1.0f) v = 1.0f;
        v = v <= 0.0031308f ? 12.92f * v : 1.055f * powf(v, 1.0f / 2.4f) - 0.055f;
        t[i] = (uint16_t)(v * 4080.0f + 0.5f);
    }
}
/* c25: what is still missing to the wanted mean when the sensor is at its limit, up to four times. Raise slowly after startup, drop immediately when light returns. */
static inline float pdx_raw_boost(float old, uint32_t mean) {
    float want = mean ? 160.0f / (float)mean : 4.0f;
    want = want < 1.1f ? 1.0f : want > 4.0f ? 4.0f : want;
    return old < 1.0f || want <= old ? want : old + (want - old) * 0.125f;
}
static inline void pdx_raw_tables_boost(PdxRawTables *t, uint32_t black, const PdxRawBalance *w, float boost) {
    pdx_raw_table(t->r, black, (w->valid ? w->r : 1.0f) * boost);
    pdx_raw_table(t->g, black, (w->valid ? w->g : 1.0f) * boost);
    pdx_raw_table(t->b, black, (w->valid ? w->b : 1.0f) * boost);
}
static inline void pdx_raw_tables(PdxRawTables *t, uint32_t black, const PdxRawBalance *w) {
    pdx_raw_table(t->r, black, w->valid ? w->r : 1.0f);
    pdx_raw_table(t->g, black, w->valid ? w->g : 1.0f);
    pdx_raw_table(t->b, black, w->valid ? w->b : 1.0f);
}

/* One line through the tables, one pixel of margin on both sides; the margin mirrors around the edge pixel, which keeps the colour order. */
static inline void pdx_raw_line(const PdxRawImage *m, const PdxRawTables *t, uint32_t y, uint16_t *restrict out) {
    const uint8_t *restrict p = m->raw + (size_t)y * m->stride;
    const uint16_t *even = (y & 1u) ? t->g : t->r, *odd = (y & 1u) ? t->b : t->g;
    const uint32_t w = m->width;
    for (uint32_t x = 0u; x < w; x += 4u, p += 5) {
        const uint32_t low = p[4];
        out[1u + x] = even[((uint32_t)p[0] << 2) | (low & 3u)];
        out[2u + x] = odd[((uint32_t)p[1] << 2) | ((low >> 2) & 3u)];
        out[3u + x] = even[((uint32_t)p[2] << 2) | ((low >> 4) & 3u)];
        out[4u + x] = odd[((uint32_t)p[3] << 2) | (low >> 6)];
    }
    out[0] = out[2];
    out[w + 1u] = out[w - 1u];
}

/* up, c, down point at pixel 0. A line that starts with red (rggb row 0) or with green (row 1). */
static inline void pdx_raw_rgb(const uint16_t *restrict up, const uint16_t *restrict c, const uint16_t *restrict down, uint32_t w, int green_first,
                               uint16_t *restrict r, uint16_t *restrict g, uint16_t *restrict b) {
    uint16_t *restrict own = green_first ? b : r, *restrict other = green_first ? r : b;
    const uint32_t at = green_first ? 1u : 0u;                  /* where this line's own colour is */
    const uint16_t *restrict u0 = up + at, *restrict c0 = c + at, *restrict d0 = down + at;
    uint16_t *restrict own0 = own + at, *restrict g0 = g + at, *restrict other0 = other + at;
    for (uint32_t k = 0u; k < w / 2u; ++k) {
        const uint32_t x = 2u * k;
        own0[x] = c0[x];
        g0[x] = (uint16_t)((c0[(int32_t)x - 1] + c0[x + 1u] + u0[x] + d0[x] + 2u) >> 2);
        other0[x] = (uint16_t)((u0[(int32_t)x - 1] + u0[x + 1u] + d0[(int32_t)x - 1] + d0[x + 1u] + 2u) >> 2);
    }
    const uint32_t gt = 1u - at;
    const uint16_t *restrict u1 = up + gt, *restrict c1 = c + gt, *restrict d1 = down + gt;
    uint16_t *restrict own1 = own + gt, *restrict g1 = g + gt, *restrict other1 = other + gt;
    for (uint32_t k = 0u; k < w / 2u; ++k) {
        const uint32_t x = 2u * k;
        own1[x] = (uint16_t)((c1[(int32_t)x - 1] + c1[x + 1u] + 1u) >> 1);
        g1[x] = c1[x];
        other1[x] = (uint16_t)((u1[x] + d1[x] + 1u) >> 1);
    }
}

typedef struct PdxYuvMatrix { int32_t y[3], u[3], v[3], y_add; } PdxYuvMatrix;     /* 1/16384 of an 8-bit step per input step of 1/16 */
static inline PdxYuvMatrix pdx_yuv_matrix(int bt709, int full) {
    const double kr = bt709 ? 0.2126 : 0.299, kb = bt709 ? 0.0722 : 0.114, kg = 1.0 - kr - kb;
    const double sy = 16384.0 * (full ? 1.0 : 219.0 / 255.0), sc = 16384.0 * (full ? 1.0 : 224.0 / 255.0);
    PdxYuvMatrix m;
    m.y[0] = (int32_t)lrint(kr * sy); m.y[2] = (int32_t)lrint(kb * sy); m.y[1] = (int32_t)lrint(sy) - m.y[0] - m.y[2];
    m.u[0] = (int32_t)lrint(-kr / (2.0 * (1.0 - kb)) * sc); m.u[2] = (int32_t)lrint(0.5 * sc); m.u[1] = -m.u[0] - m.u[2];
    m.v[0] = (int32_t)lrint(0.5 * sc); m.v[2] = (int32_t)lrint(-kb / (2.0 * (1.0 - kr)) * sc); m.v[1] = -m.v[0] - m.v[2];
    m.y_add = ((full ? 0 : 16) << 18) + (1 << 17);
    (void)kg;
    return m;
}
static inline uint8_t pdx_clip8(int32_t v) { return (uint8_t)(v < 0 ? 0 : v > 255 ? 255 : v); }
static inline void pdx_raw_y(const uint16_t *restrict r, const uint16_t *restrict g, const uint16_t *restrict b, uint32_t w, const PdxYuvMatrix *m, int reverse, uint8_t *restrict out) {
    const int32_t a = m->y[0], c = m->y[1], d = m->y[2], add = m->y_add;
    if (reverse) for (uint32_t x = 0u; x < w; ++x) out[w - 1u - x] = (uint8_t)((r[x] * a + g[x] * c + b[x] * d + add) >> 18);
    else for (uint32_t x = 0u; x < w; ++x) out[x] = (uint8_t)((r[x] * a + g[x] * c + b[x] * d + add) >> 18);
}
static inline void pdx_raw_uv(uint16_t *const r[2], uint16_t *const g[2], uint16_t *const b[2], uint32_t w, const PdxYuvMatrix *m, int reverse, uint8_t *restrict out) {
    const uint16_t *restrict r0 = r[0], *restrict r1 = r[1], *restrict g0 = g[0], *restrict g1 = g[1], *restrict b0 = b[0], *restrict b1 = b[1];
    const PdxYuvMatrix k = *m;
    const uint32_t half = w / 2u;
    for (uint32_t n = 0u; n < half; ++n) {
        const uint32_t x = 2u * n, to = reverse ? half - 1u - n : n;
        const int32_t sr = r0[x] + r0[x + 1u] + r1[x] + r1[x + 1u], sg = g0[x] + g0[x + 1u] + g1[x] + g1[x + 1u], sb = b0[x] + b0[x + 1u] + b1[x] + b1[x + 1u];
        out[2u * to] = pdx_clip8((sr * k.u[0] + sg * k.u[1] + sb * k.u[2] + (128 << 20) + (1 << 19)) >> 20);
        out[2u * to + 1u] = pdx_clip8((sr * k.v[0] + sg * k.v[1] + sb * k.v[2] + (128 << 20) + (1 << 19)) >> 20);
    }
}

/* Lines [from, to) of the source, both even, into an output of the same size. flip: bit 0 mirrors left and right, bit 1 top and bottom.
 * Strips are independent of each other and may run at the same time. */
typedef struct {
    uint16_t line[4][PDX_RAW_MAX_WIDTH+2u],rgb[6][PDX_RAW_MAX_WIDTH];
    uint16_t xi[PDX_RAW_MAX_WIDTH],xn[PDX_RAW_MAX_WIDTH],xp[PDX_RAW_MAX_WIDTH];
} PdxScratch;
static inline void pdx_raw_convert_scratch(PdxScratch *scratch,const PdxRawImage *m, const PdxRawTables *t, const PdxYuvMatrix *k, uint32_t flip, const PdxNv12 *out, uint32_t from, uint32_t to) {
    uint16_t (*line)[PDX_RAW_MAX_WIDTH+2u]=scratch->line, (*rgb)[PDX_RAW_MAX_WIDTH]=scratch->rgb;
    uint16_t *l[4] = { line[0], line[1], line[2], line[3] };
    uint16_t *const r[2] = { rgb[0], rgb[1] }, *const g[2] = { rgb[2], rgb[3] }, *const b[2] = { rgb[4], rgb[5] };
    const uint32_t w = m->width, h = m->height;
    if (from >= to || to > h || w > PDX_RAW_MAX_WIDTH || out->width != w || out->height != h) return;
    pdx_raw_line(m, t, from ? from - 1u : 1u, l[0]);
    pdx_raw_line(m, t, from, l[1]);
    for (uint32_t y = from; y < to; y += 2u) {
        pdx_raw_line(m, t, y + 1u, l[2]);
        pdx_raw_line(m, t, y + 2u < h ? y + 2u : h - 2u, l[3]);
        for (uint32_t n = 0u; n < 2u; ++n) {
            const uint32_t to_line = (flip & 2u) ? h - 1u - (y + n) : y + n;
            pdx_raw_rgb(l[n] + 1, l[n + 1u] + 1, l[n + 2u] + 1, w, (int)n, r[n], g[n], b[n]);
            pdx_raw_y(r[n], g[n], b[n], w, k, (int)(flip & 1u), out->y + (size_t)to_line * out->y_stride);
        }
        const uint32_t to_uv = (flip & 2u) ? h / 2u - 1u - y / 2u : y / 2u;
        pdx_raw_uv(r, g, b, w, k, (int)(flip & 1u), out->uv + (size_t)to_uv * out->uv_stride);
        uint16_t *const a = l[0], *const c = l[1];
        l[0] = l[2]; l[1] = l[3]; l[2] = a; l[3] = c;
    }
}

/* c25: half the size in both directions, for the 12 MP rear preview: each cell of 2x2 becomes one pixel, its greens averaged. No interpolation,
 * less noise, and about the work of the front camera's 3 MP. The source's width a multiple of 8, its height of 4; lines are the output's. */
static inline void pdx_raw_half_scratch(PdxScratch *scratch,const PdxRawImage *m, const PdxRawTables *t, const PdxYuvMatrix *k, uint32_t flip, const PdxNv12 *out, uint32_t from, uint32_t to) {
    uint16_t (*rgb)[PDX_RAW_MAX_WIDTH]=scratch->rgb;
    uint16_t *const r[2] = { rgb[0], rgb[1] }, *const g[2] = { rgb[2], rgb[3] }, *const b[2] = { rgb[4], rgb[5] };
    const uint32_t w = m->width / 2u, h = m->height / 2u;
    if (from >= to || to > h || ((from | to) & 1u) || m->width > PDX_RAW_MAX_WIDTH || (m->width & 7u) || (m->height & 3u) || out->width != w || out->height != h) return;
    for (uint32_t y = from; y < to; y += 2u) {
        for (uint32_t n = 0u; n < 2u; ++n) {
            const uint8_t *restrict p = m->raw + (size_t)(2u * (y + n)) * m->stride, *restrict q = p + m->stride;
            uint16_t *restrict R = r[n], *restrict G = g[n], *restrict B = b[n];
            for (uint32_t x = 0u; x < w; x += 2u, p += 5, q += 5) {
                const uint32_t a = p[4], c = q[4];
                R[x] = t->r[((uint32_t)p[0] << 2) | (a & 3u)];
                R[x + 1u] = t->r[((uint32_t)p[2] << 2) | ((a >> 4) & 3u)];
                G[x] = t->g[((((uint32_t)p[1] << 2) | ((a >> 2) & 3u)) + (((uint32_t)q[0] << 2) | (c & 3u)) + 1u) >> 1];
                G[x + 1u] = t->g[((((uint32_t)p[3] << 2) | (a >> 6)) + (((uint32_t)q[2] << 2) | ((c >> 4) & 3u)) + 1u) >> 1];
                B[x] = t->b[((uint32_t)q[1] << 2) | ((c >> 2) & 3u)];
                B[x + 1u] = t->b[((uint32_t)q[3] << 2) | (c >> 6)];
            }
            const uint32_t line = (flip & 2u) ? h - 1u - (y + n) : y + n;
            pdx_raw_y(R, G, B, w, k, (int)(flip & 1u), out->y + (size_t)line * out->y_stride);
        }
        const uint32_t line = (flip & 2u) ? h / 2u - 1u - y / 2u : y / 2u;
        pdx_raw_uv(r, g, b, w, k, (int)(flip & 1u), out->uv + (size_t)line * out->uv_stride);
    }
}

/* ---------------------------------------------------------------- size */
/* The largest centred part of the source with the output's proportions, even everywhere. */
static inline void pdx_fit(uint32_t sw, uint32_t sh, uint32_t dw, uint32_t dh, uint32_t *x, uint32_t *y, uint32_t *w, uint32_t *h) {
    uint64_t cw = sw, ch = sh;
    if ((uint64_t)sw * dh > (uint64_t)sh * dw) cw = (uint64_t)sh * dw / dh; else ch = (uint64_t)sw * dh / dw;
    *w = (uint32_t)(cw & ~1ull); *h = (uint32_t)(ch & ~1ull);
    if (*w < 2u) *w = 2u;
    if (*h < 2u) *h = 2u;
    *x = ((sw - *w) / 2u) & ~1u; *y = ((sh - *h) / 2u) & ~1u;
}
/* c38: zoom. What has to be developed of a w x h picture (both multiples of 8) for its centred part of vw x vh, a real number of pixels: a little more, in
 * steps of 8, so that x is a multiple of 4 (whole RAW10 groups) and x/2, y/2 are even (the colour order of the binned picture stays). */
typedef struct PdxRegion { uint32_t x, y, w, h; float vw, vh; } PdxRegion;
static inline PdxRegion pdx_region(uint32_t w, uint32_t h, float zoom) {
    PdxRegion r = {0u, 0u, w, h, (float)w, (float)h};
    if (!(zoom > 1.0005f)) return r;
    if (zoom > 16.0f) zoom = 16.0f;
    r.vw = (float)w / zoom; r.vh = (float)h / zoom;
    if ((w | h) & 7u) return r;
    const uint32_t nw = ((uint32_t)r.vw + 16u) & ~7u, nh = ((uint32_t)r.vh + 16u) & ~7u;
    if (nw < w) { r.w = nw; r.x = (w - nw) / 2u; }
    if (nh < h) { r.h = nh; r.y = (h - nh) / 2u; }
    return r;
}
/* c43: only the rows an output of dw x dh shows of r (a wide picture cut from 4:3), and 8 more on each side; y stays a multiple of 8. */
static inline PdxRegion pdx_region_rows(PdxRegion r, uint32_t dw, uint32_t dh) {
    const float see = r.vw * (float)dh / (float)dw;
    if (!dw || !(see < r.vh)) return r;
    const uint32_t need = ((uint32_t)see + 24u) & ~7u;
    if (need + 16u > r.h) return r;
    const uint32_t cut = ((r.h - need) / 2u) & ~7u;
    r.y += cut; r.h -= 2u * cut; r.vh = see;
    return r;
}
/* The part of the source with the output's proportions, in 1/256 pixel: at[2], size[2]. vw/vh of the whole source: exactly pdx_fit. */
static inline void pdx_fit_view(uint32_t sw, uint32_t sh, uint32_t dw, uint32_t dh, float vw, float vh, uint32_t at[2], uint32_t size[2]) {
    if (vw >= (float)sw && vh >= (float)sh) {
        pdx_fit(sw, sh, dw, dh, at, at + 1, size, size + 1);
        for (int i = 0; i < 2; ++i) { at[i] *= 256u; size[i] *= 256u; }
        return;
    }
    if (vw > (float)sw) vw = (float)sw;
    if (vh > (float)sh) vh = (float)sh;
    if (vw * (float)dh > vh * (float)dw) vw = vh * (float)dw / (float)dh; else vh = vw * (float)dh / (float)dw;
    size[0] = (uint32_t)(vw * 256.0f) & ~3u; size[1] = (uint32_t)(vh * 256.0f) & ~3u;
    if (size[0] < 1024u) size[0] = 1024u;
    if (size[1] < 1024u) size[1] = 1024u;
    at[0] = (sw * 256u - size[0]) / 2u; at[1] = (sh * 256u - size[1]) / 2u;
}
/* where output sample n of dn takes its value in [from, from + size), 1/256 pixel: centre on centre, 8 bits of fraction */
static inline uint32_t pdx_place(uint32_t n, uint32_t from, uint32_t size, uint32_t dn, uint32_t *next, uint32_t *part) {
    int64_t at = ((int64_t)(2u * n + 1u) * size) / (2u * (int64_t)dn) - 128;
    if (at < 0) at = 0;
    if (at > (int64_t)size - 256) at = (int64_t)size - 256;
    at += from;
    const uint32_t i = (uint32_t)(at >> 8);
    *part = (uint32_t)(at & 255);
    *next = i < (from + size - 1u) >> 8 ? i + 1u : i;
    return i;
}
/* Bilinear, output lines [from, to) of the luma plane, both even; the chroma lines belonging to them go along. */
static inline void pdx_nv12_view_scratch(PdxScratch *scratch,const PdxNv12 *s, const PdxNv12 *d, float vw, float vh, uint32_t from, uint32_t to) {
    uint32_t at[2], size[2];
    uint16_t *xi=scratch->xi,*xn=scratch->xn,*xp=scratch->xp;
    if (d->width > PDX_RAW_MAX_WIDTH || !d->width || !d->height || from >= to || to > d->height) return;
    pdx_fit_view(s->width, s->height, d->width, d->height, vw, vh, at, size);
    for (int plane = 0; plane < 2; ++plane) {
        const uint32_t half = (uint32_t)plane, dw = d->width >> half, dh = d->height >> half, step = 1u + half;
        const uint32_t ax = at[0] >> half, ay = at[1] >> half, sw = size[0] >> half, sh = size[1] >> half;
        const int same = sw == dw * 256u && sh == dh * 256u && !((ax | ay) & 255u);
        const uint8_t *base = plane ? s->uv : s->y;
        const uint32_t ss = plane ? s->uv_stride : s->y_stride, ds = plane ? d->uv_stride : d->y_stride;
        uint8_t *out = plane ? d->uv : d->y;
        for (uint32_t x = 0u; x < dw; ++x) { uint32_t n, p; xi[x] = (uint16_t)pdx_place(x, ax, sw, dw, &n, &p); xn[x] = (uint16_t)n; xp[x] = (uint16_t)p; }
        for (uint32_t y = from >> half; y < to >> half; ++y) {
            uint32_t n, p;
            const uint32_t i = pdx_place(y, ay, sh, dh, &n, &p);
            const uint8_t *restrict a = base + (size_t)i * ss, *restrict b = base + (size_t)n * ss;
            uint8_t *restrict o = out + (size_t)y * ds;
            if (same) { memcpy(o, a + (size_t)(ax >> 8) * step, (size_t)dw * step); continue; }
            for (uint32_t x = 0u; x < dw; ++x) for (uint32_t c = 0u; c < step; ++c) {
                const uint32_t l = xi[x] * step + c, r = xn[x] * step + c, q = xp[x];
                const uint32_t top = a[l] * (256u - q) + a[r] * q, low = b[l] * (256u - q) + b[r] * q;
                o[x * step + c] = (uint8_t)((top * (256u - p) + low * p + 32768u) >> 16);
            }
        }
    }
}
static inline void pdx_nv12_fit_scratch(PdxScratch *scratch,const PdxNv12 *s, const PdxNv12 *d, uint32_t from, uint32_t to) {
    pdx_nv12_view_scratch(scratch, s, d, (float)s->width, (float)s->height, from, to);
}
/* c38: the signed mean above black of all but the lit cells, r g b in sensor steps. In a dark room it holds the colour of the little light there is, which no
 * single place in the picture shows. Returns the number of cells. */
static inline uint32_t pdx_raw_dark(const PdxRawImage *m, float mean[3]) {
    int64_t r = 0, g = 0, b = 0;
    uint32_t n = 0u;
    for (uint32_t y = 0u; y + 1u < m->height; y += 16u) for (uint32_t x = 0u; x + 1u < m->width; x += 16u) {
        const uint32_t pr = pdx_raw_pixel(m, x, y), pg = pdx_raw_pixel(m, x + 1u, y) + pdx_raw_pixel(m, x, y + 1u), pb = pdx_raw_pixel(m, x + 1u, y + 1u);
        if (pr > m->black + 40u || pg > 2u * m->black + 80u || pb > m->black + 40u) continue;
        r += 2 * (int64_t)pr; g += pg; b += 2 * (int64_t)pb; ++n;
    }
    for (int i = 0; i < 3; ++i) mean[i] = n ? (float)(i == 0 ? r : i == 1 ? g : b) / (2.0f * (float)n) - (float)m->black : 0.0f;
    return n;
}
#endif
