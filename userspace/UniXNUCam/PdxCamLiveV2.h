#pragma once
#include "PdxCamLiveAbi.h"
// Lens numbering from lenses.patch. One shared C wire ABI for both endpoints.
enum Lens : uint32_t { Front663=PDX_FRONT663, Wide563=PDX_WIDE563,
                       Main888=PDX_MAIN888, Tele650=PDX_TELE650, NoLens=4 };
static inline unsigned pdxRoute(unsigned lens,bool mains60){
    return lens | (lens==Main888?PDX_ALLOW_IMX888:0u) | (mains60?PDX_MAINS60:0u);
}
