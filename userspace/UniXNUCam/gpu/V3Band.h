#pragma once
#include <algorithm>
#include <cstdint>
// c39: the five level development runs in bands of rows, so that weights and pyramid never cover the whole picture.
// Tops are multiples of 32: every level keeps the parity it has in the full pyramid. An artificial edge reaches
// 2,6,14,30,62 rows up the levels, so 96 rows of context leave the core bit identical to one full pass.
constexpr int kV3Core=512,kV3Pad=96;
struct V3Band {int y,core,top,rows,skip;};
inline V3Band v3Band(int h,int y){
    const int top=std::max(0,y-kV3Pad),core=std::min(kV3Core,h-y);
    return {y,core,top,std::min(h,y+core+kV3Pad)-top,y-top};
}
inline int v3BandRows(int h){return std::min(h,kV3Core+2*kV3Pad);}
