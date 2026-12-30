#pragma once
#include <algorithm>
// What the picture is multiplied by. boost: pdx_raw_boost() of the mean as metered, that is with the bias put back.
inline float v36Exposure(float boost,float recover){
    return std::clamp((boost>=1.f?boost:1.f)*(recover>1.f?recover:1.f),1.f,8.f);
}
