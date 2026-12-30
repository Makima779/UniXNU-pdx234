#pragma once
// v36: host side of the photo path, plain C++ so the tests run the same lines.
#include "Shared.h"
#include "V3Budget.h"
#include "V3Limits.h"
#include "V36Night.h"
#include <algorithm>
// Noise of one frame of the burst from what measure() saw: sigmaDark where the signal averages about 20 steps, sigmaMid about 110. sigmaMid also
// holds the texture of the scene, so the shot part may not claim more than the dark areas allow (all of sigmaDark^2 at 16 steps).
inline void v36BurstNoise(Params &p,const White &w){
    if(!(w.sigmaDark>0))return;
    const float dark=w.sigmaDark*w.sigmaDark,mid=w.sigmaMid*w.sigmaMid;
    p.shot=std::clamp(std::min((mid-dark)/90.f,dark/16.f),.02f,4.f);
    p.readVar=std::max(.3f,dark-16.f*p.shot*.75f);
}
// The same after the merge: where the mid tones of a scene are all cloth or leaves, measure() reads their texture as noise and the photo loses it.
// If all of sigmaDark^2 at 16 steps were shot noise, 110 steps would show 2.6 times the sigma; no sensor has more.
inline void v36Merged(White &w){w.sigmaMid=std::min(w.sigmaMid,2.6f*w.sigmaDark);}
// Highest point ahead of a burst of this size, from what the process holds now: all raw pictures plus their copy, then without them the alignment.
inline bool v36Fits(uint64_t now,const V3Budget &b,int frames){
    const uint64_t limit=(kV3PeakMB-6)*1048576,freed=uint64_t(frames-1)*b.rawPage,left=now>freed?now-freed:0;
    return now+b.copy<limit&&left+std::max(b.alignment,b.merge)<limit;
}
