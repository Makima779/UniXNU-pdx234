#pragma once
#include "NativeDpuBackend.h"
struct PdxFrame {
    native_dpu::LayerDesc layers[4]{};
    IOMemoryDescriptor *memory[4]{};
    unsigned count=0,bg=0,wm[4]{},epoch[4]{};
    uint64_t born=0,start=0; // first attempt, start of the current wait
    unsigned why=0;
    bool sent=false;
    void *gop=nullptr;       // validated 1096x2560x4384 boot frame buffer
};
// accepted video layers, format, matrix; refused frames, reason, format, source w:h, target w:h
extern "C" {extern unsigned pdx4_video[8];}
extern "C" unsigned pdx4_stage();
// Published stage, or the one an automatic retry will bring back.
extern "C" unsigned pdx4_expected();
// 0 no retry, 1 due now, 2 needed by this frame but not yet possible.
extern "C" unsigned pdx4_rearm(bool must,bool go);
extern "C" int pdx4_flip(PdxFrame *);
extern "C" bool pdx4_properties(unsigned);
extern "C" bool pdx4_legacy_safe(IOMemoryDescriptor*);
extern "C" bool pdx4_blank();

extern "C" bool pdx4_check_plan(PdxFrame *);
extern "C" {extern unsigned pdx4_color[4],pdx4_skip[5];}
