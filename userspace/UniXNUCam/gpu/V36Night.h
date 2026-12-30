#pragma once
// v36: how many pictures a photo takes, and what a night mode would ask of the sensor. Plain C++, the tests run the same lines.
#include <algorithm>
#include <cstdint>
enum : unsigned {kV36Few=6,kV36Most=8};
// Noise of one frame in the dark parts, in raw steps (about 6 at gain 16, 9 at 32). Up to there six pictures are enough: two more
// cost about 0.9 s of GPU time.
// The gap between the two limits keeps the ring from changing its size back and forth.
inline unsigned v36Frames(unsigned now,float sigmaDark){
    return sigmaDark>=(now==kV36Most?6.8f:8.f)?kV36Most:kV36Few;
}
// Plan for a night mode. Only `frames` at a shutter of 30 ms or less is in use: the kernel (C49) holds the shutter within one frame of 33 ms so that the
// preview keeps 30 fps, anything longer needs a longer frame from the sensor first (slow != 0).
struct V36Night {unsigned frames,shutterUs;float gain;unsigned slow,totalMs;};
// need: exposure the meter asks for, as gain at 30 ms. speed: movement in the picture, px per second of the raw frame. mains: 10000 or 8333 us.
inline V36Night v36Night(float need,float speed,unsigned mains,bool slowShutter){
    constexpr unsigned base=30000;constexpr float most=32.f;
    V36Night p={need>24.f?kV36Most:kV36Few,base/mains*mains,0,0,0};
    if(slowShutter&&need>8.f){
        // No more than 2 px of blur, whole periods of the mains, no more than 1.0 s for all of the pictures.
        const float blur=speed>1.f?2.e6f/speed:1.e6f;
        const unsigned limit=unsigned(std::min(blur,120000.f));
        const float want=base*need/8.f;                  // gain 8 is where read noise stops mattering
        const unsigned t=unsigned(std::min(float(limit),want))/mains*mains;
        if(t>p.shutterUs){p.shutterUs=t;p.slow=1;p.frames=std::clamp(1000000u/t,unsigned(kV36Few),unsigned(kV36Most));}
    }
    p.gain=std::clamp(need*base/float(p.shutterUs),1.f,most);
    p.totalMs=p.frames*std::max(p.shutterUs,33333u)/1000u;
    return p;
}
