// c36: how many rows of blocks the next piece of a merge gets. The kernel takes one dispatch without progress for 500..1000 ms as a hang and resets the
// GPU, and Metal still reports the command buffer as completed; so pieces aim far below that and start small.
#pragma once
#define PDX_STRIP_MS 60.0        // what a piece should take
#define PDX_STRIP_FIRST_TEAM 24  // mergeCooperative: about 240 ms for 188 rows on 12 MP
static inline int pdx_strip_next(int rows, double ms) {
    const double want = ms > 0.0 ? rows * PDX_STRIP_MS / ms : rows * 2.0;
    const int least = rows / 8 > 1 ? rows / 8 : 1, most = rows * 2;      // grow slowly, shrink fast
    return want < least ? least : want > most ? most : (int)want;
}
