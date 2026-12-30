#pragma once
#include "V3Profiles.h"
#include "V3Limits.h"
#include <atomic>
#include <cmath>
#include <cstdint>
static_assert(sizeof(Params)==148 && sizeof(StoredRGB)==6);
struct V3Once {
    std::atomic_flag started=ATOMIC_FLAG_INIT;
    bool claim(){return !started.test_and_set(std::memory_order_acq_rel);}
};
static constexpr unsigned v3WarmOptions=(3u<<20)|(1u<<22);
inline bool v3Zoom(unsigned route,float z){
    // c39: UniXNUCam.mm reports MaxZoomFactor 1.35 for the telephoto, CMCapture enlarges the rest itself. The ISP
    // zoom therefore stops there and 5.2/3.5 never arrived: at its limit the picture is shown at 4.7x or more.
    return (route==2 && z>=1.5f) || (route==3 && z>=1.35f);
}
// Reciprocal K. Gain ratio is a proxy, not a measurement of the illuminant.
inline float v3Mired(White w){
    return std::clamp(266.f-155.f*std::log(std::max(.1f,w.r)/std::max(.1f,w.b)),150.f,400.f);
}
template<int N,int L>
inline void v3Blend(float m,const float (&a)[N],const float (&s)[N][L],float *d){
    int i=0;
    while(i<N-2 && m>a[i+1])++i;
    float t=sat((m-a[i])/(a[i+1]-a[i]));
    for(int j=0;j<L;++j)d[j]=lerpf(s[i][j],s[i+1][j],t);
}
inline void v3Calibrate(Params &p,unsigned route,White w,float *grid){
    const auto &s=v3Profiles[route&3];
    const float c[]={185,213,270,330,357,385},l[]={182,217,286,377};
    v3Blend(v3Mired(w),c,s.cc,p.cc);
    v3Blend(v3Mired(w),l,s.grid,grid);
    for(int j=0;j<9;j+=3){
        float sum=p.cc[j]+p.cc[j+1]+p.cc[j+2];
        for(int i=j;i<j+3;++i)p.cc[i]/=sum;
    }
    for(int i=221;i<442;++i)grid[i]=grid[i+221]=.5f*(grid[i]+grid[i+221]);
    p.black=64.f;p.autoBlack=0;
    if(w.sigmaDark>0){
        p.readVar=w.sigmaDark*w.sigmaDark;
        p.shot=std::clamp((w.sigmaMid*w.sigmaMid-p.readVar)/90.f,0.f,4.f);
    }
}
inline void v3Lut(StoredRGB *dst,int mode){
    for(int i=0;i<4913;i++){
        float r=(i%17)/16.f,g=(i/17%17)/16.f,b=(i/289)/16.f;
        float y=.2126f*r+.7152f*g+.0722f*b;
        float skin=sat((r-g)*10)*sat((g-b)*12)*sat((.6f-r+b)*5);
        float k=mode==2?-.048f:mode==1?0.f:.018f;
        float satGain=mode==1?1.f:1.f+.035f*(1.f-skin);
        float tint=k*4*y*(1-y)*std::min(1.f,std::abs(r-b)*4)*(1-.65f*skin);
        dst[i]=storeRGB({sat(y+(r-y)*satGain+tint),sat(y+(g-y)*satGain),sat(y+(b-y)*satGain-tint)});
    }
}
